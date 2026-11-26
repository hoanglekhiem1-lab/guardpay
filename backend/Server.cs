using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace GuardPay
{
    public class Program
    {
        public static int Port = 8080;
        public static string RootDir = "";
        public static string PublicDir = "";
        public static string DataFile = "";
        public static string JwtSecret = "guardpay_jwt_secret_2026_v1_change_in_prod_9f8a7b6c5d4e3f2a";
        public static string SigningKey = "guardpay_tx_signing_key_2026_v1_change_in_prod_1a2b3c4d5e6f";
        public static DateTime StartedAt = DateTime.UtcNow;

        private static readonly object DbLock = new object();
        private static readonly object SseLock = new object();
        private static readonly List<SseClient> SseClients = new List<SseClient>();
        private static DatabaseModel Db = new DatabaseModel();
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };

        public static void Main(string[] args)
        {
            if (args.Length >= 1)
            {
                int parsedPort;
                if (int.TryParse(args[0], out parsedPort) && parsedPort > 0 && parsedPort < 65536)
                {
                    Port = parsedPort;
                }
            }
            RootDir = args.Length >= 2 ? args[1] : AppDomain.CurrentDomain.BaseDirectory;
            PublicDir = Path.Combine(RootDir, "public");
            string dataDir = Path.Combine(RootDir, "data");
            if (!Directory.Exists(dataDir)) Directory.CreateDirectory(dataDir);
            DataFile = Path.Combine(dataDir, "guardpay-db.json");

            // Allow self-test flag without opening sockets
            if (args.Contains("--selftest"))
            {
                RunSelfTest();
                return;
            }

            LoadOrSeedDatabase();

            // Heartbeat timer for SSE clients
            Timer heartbeat = new Timer(SendSseHeartbeat, null, 15000, 15000);

            TcpListener listener = new TcpListener(IPAddress.Loopback, Port);
            listener.Start();
            Console.WriteLine("[GuardPay] Listening on http://127.0.0.1:" + Port);
            Console.WriteLine("[GuardPay] Serving static files from " + PublicDir);
            Console.WriteLine("[GuardPay] Database file: " + DataFile);

            try
            {
                while (true)
                {
                    TcpClient client = listener.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(HandleClient, client);
                }
            }
            finally
            {
                heartbeat.Dispose();
                listener.Stop();
            }
        }

        private static void RunSelfTest()
        {
            Console.WriteLine("[SelfTest] Running crypto & database verification...");
            string hash = CryptoUtil.HashPassword("TestPass123!");
            if (!CryptoUtil.VerifyPassword("TestPass123!", hash)) throw new Exception("PBKDF2 verify failed");
            if (CryptoUtil.VerifyPassword("WrongPass!", hash)) throw new Exception("PBKDF2 false positive");

            string jwt = CryptoUtil.CreateJwt("12345", "demo@guardpay.app", JwtSecret, 3600);
            Dictionary<string, object> claims = CryptoUtil.VerifyJwt(jwt, JwtSecret);
            if (claims == null || GetStr(claims, "sub") != "12345") throw new Exception("JWT verify failed");

            string secret = CryptoUtil.GenerateBase32Secret();
            string code = CryptoUtil.ComputeTotp(secret, DateTime.UtcNow);
            if (!CryptoUtil.VerifyTotp(secret, code)) throw new Exception("TOTP verify failed");

            LoadOrSeedDatabase();
            Dictionary<string, object> chain = VerifyAuditChainLocked("12345");
            if (!(bool)chain["valid"]) throw new Exception("Seeded audit chain invalid");

            Console.WriteLine("[SelfTest] PBKDF2-HMAC-SHA256: OK");
            Console.WriteLine("[SelfTest] HS256 JWT: OK");
            Console.WriteLine("[SelfTest] RFC 6238 TOTP (sample code " + code + "): OK");
            Console.WriteLine("[SelfTest] Seeded DB & Hash-Chained Audit Logs (" + chain["checkedCount"] + " entries): OK");
            Console.WriteLine("[SelfTest] ALL CHECKS PASSED.");
        }

        // ==================== HTTP ENGINE ====================

        private class HttpReq
        {
            public string Method;
            public string RawUrl;
            public string Path;
            public Dictionary<string, string> Query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public string Body = "";
            public string RemoteIp = "127.0.0.1";
        }

        private class SseClient
        {
            public string Channel; // "user:<id>" or "merchant"
            public TcpClient Client;
            public NetworkStream Stream;
            public readonly object WriteLock = new object();
        }

        private static void HandleClient(object state)
        {
            TcpClient client = (TcpClient)state;
            bool keepOpenForSse = false;
            try
            {
                client.ReceiveTimeout = 10000;
                client.SendTimeout = 10000;
                NetworkStream stream = client.GetStream();

                HttpReq req = ReadHttpRequest(stream, client);
                if (req == null)
                {
                    client.Close();
                    return;
                }

                // SSE Streams
                if (req.Method == "GET" && req.Path == "/api/events/stream")
                {
                    string token = req.Query.ContainsKey("token") ? req.Query["token"] : ExtractBearerToken(req);
                    Dictionary<string, object> claims = CryptoUtil.VerifyJwt(token, JwtSecret);
                    if (claims == null)
                    {
                        WriteJsonResponse(stream, 401, Dict("error", "Unauthorized SSE token"));
                        client.Close();
                        return;
                    }
                    string userId = GetStr(claims, "sub");
                    keepOpenForSse = true;
                    StartSseSession(client, stream, "user:" + userId);
                    return;
                }

                if (req.Method == "GET" && req.Path == "/api/merchant-sim/stream")
                {
                    keepOpenForSse = true;
                    StartSseSession(client, stream, "merchant");
                    return;
                }

                // CORS preflight
                if (req.Method == "OPTIONS")
                {
                    WriteRawResponse(stream, 204, "text/plain", new byte[0]);
                    return;
                }

                // Route API vs Static
                if (req.Path.StartsWith("/api/"))
                {
                    RouteApi(req, stream);
                }
                else
                {
                    ServeStaticFile(req.Path, stream);
                }
            }
            catch (Exception ex)
            {
                if (!keepOpenForSse)
                {
                    try
                    {
                        if (client.Connected)
                        {
                            WriteJsonResponse(client.GetStream(), 500, Dict("error", "Internal server error", "detail", ex.Message));
                        }
                    }
                    catch { }
                }
            }
            finally
            {
                if (!keepOpenForSse)
                {
                    try { client.Close(); } catch { }
                }
            }
        }

        private static HttpReq ReadHttpRequest(NetworkStream stream, TcpClient client)
        {
            MemoryStream headerBuf = new MemoryStream();
            byte[] one = new byte[1];
            int matched = 0;
            while (headerBuf.Length < 65536)
            {
                int n = stream.Read(one, 0, 1);
                if (n <= 0) return null;
                byte b = one[0];
                headerBuf.WriteByte(b);
                if ((matched == 0 || matched == 2) && b == '\r') matched++;
                else if ((matched == 1 || matched == 3) && b == '\n') matched++;
                else matched = (b == '\r') ? 1 : 0;
                if (matched == 4) break;
            }
            if (matched != 4) return null;

            string headerText = Encoding.UTF8.GetString(headerBuf.ToArray());
            string[] lines = headerText.Split(new[] { "\r\n" }, StringSplitOptions.None);
            if (lines.Length == 0) return null;

            string[] parts = lines[0].Split(' ');
            if (parts.Length < 2) return null;

            HttpReq req = new HttpReq();
            req.Method = parts[0].Trim().ToUpperInvariant();
            req.RawUrl = parts[1].Trim();

            try
            {
                IPEndPoint ep = client.Client.RemoteEndPoint as IPEndPoint;
                if (ep != null) req.RemoteIp = ep.Address.ToString();
            }
            catch { }

            int qIdx = req.RawUrl.IndexOf('?');
            if (qIdx >= 0)
            {
                req.Path = Uri.UnescapeDataString(req.RawUrl.Substring(0, qIdx));
                string qs = req.RawUrl.Substring(qIdx + 1);
                foreach (string pair in qs.Split('&'))
                {
                    if (string.IsNullOrEmpty(pair)) continue;
                    int eq = pair.IndexOf('=');
                    if (eq >= 0)
                    {
                        string k = Uri.UnescapeDataString(pair.Substring(0, eq).Replace("+", " "));
                        string v = Uri.UnescapeDataString(pair.Substring(eq + 1).Replace("+", " "));
                        req.Query[k] = v;
                    }
                    else
                    {
                        req.Query[Uri.UnescapeDataString(pair)] = "";
                    }
                }
            }
            else
            {
                req.Path = Uri.UnescapeDataString(req.RawUrl);
            }

            for (int i = 1; i < lines.Length; i++)
            {
                if (string.IsNullOrEmpty(lines[i])) break;
                int colon = lines[i].IndexOf(':');
                if (colon > 0)
                {
                    string k = lines[i].Substring(0, colon).Trim();
                    string v = lines[i].Substring(colon + 1).Trim();
                    req.Headers[k] = v;
                }
            }

            int contentLength = 0;
            if (req.Headers.ContainsKey("Content-Length"))
            {
                int.TryParse(req.Headers["Content-Length"], out contentLength);
            }
            if (contentLength > 0 && contentLength < 4 * 1024 * 1024)
            {
                byte[] bodyBytes = new byte[contentLength];
                int readTotal = 0;
                while (readTotal < contentLength)
                {
                    int r = stream.Read(bodyBytes, readTotal, contentLength - readTotal);
                    if (r <= 0) break;
                    readTotal += r;
                }
                req.Body = Encoding.UTF8.GetString(bodyBytes, 0, readTotal);
            }

            return req;
        }

        private static void StartSseSession(TcpClient client, NetworkStream stream, string channel)
        {
            client.ReceiveTimeout = Timeout.Infinite;
            client.SendTimeout = 10000;

            string headers =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: text/event-stream; charset=utf-8\r\n" +
                "Cache-Control: no-cache\r\n" +
                "Connection: keep-alive\r\n" +
                "Access-Control-Allow-Origin: *\r\n" +
                "\r\n" +
                "event: connected\ndata: {\"status\":\"connected\",\"channel\":\"" + channel + "\"}\n\n";

            byte[] initBytes = Encoding.UTF8.GetBytes(headers);
            stream.Write(initBytes, 0, initBytes.Length);
            stream.Flush();

            SseClient sse = new SseClient { Channel = channel, Client = client, Stream = stream };
            lock (SseLock)
            {
                SseClients.Add(sse);
            }
        }

        private static void BroadcastSse(string channel, string eventName, object payload)
        {
            string data = "event: " + eventName + "\ndata: " + Json.Serialize(payload) + "\n\n";
            byte[] bytes = Encoding.UTF8.GetBytes(data);

            List<SseClient> targets;
            lock (SseLock)
            {
                targets = SseClients.Where(c => c.Channel == channel).ToList();
            }

            List<SseClient> dead = new List<SseClient>();
            foreach (SseClient c in targets)
            {
                try
                {
                    lock (c.WriteLock)
                    {
                        c.Stream.Write(bytes, 0, bytes.Length);
                        c.Stream.Flush();
                    }
                }
                catch
                {
                    dead.Add(c);
                }
            }

            if (dead.Count > 0)
            {
                lock (SseLock)
                {
                    foreach (SseClient d in dead)
                    {
                        SseClients.Remove(d);
                        try { d.Client.Close(); } catch { }
                    }
                }
            }
        }

        private static void SendSseHeartbeat(object state)
        {
            byte[] ping = Encoding.UTF8.GetBytes(": ping\n\n");
            List<SseClient> snapshot;
            lock (SseLock)
            {
                snapshot = new List<SseClient>(SseClients);
            }
            List<SseClient> dead = new List<SseClient>();
            foreach (SseClient c in snapshot)
            {
                try
                {
                    lock (c.WriteLock)
                    {
                        c.Stream.Write(ping, 0, ping.Length);
                        c.Stream.Flush();
                    }
                }
                catch
                {
                    dead.Add(c);
                }
            }
            if (dead.Count > 0)
            {
                lock (SseLock)
                {
                    foreach (SseClient d in dead)
                    {
                        SseClients.Remove(d);
                        try { d.Client.Close(); } catch { }
                    }
                }
            }
        }

        private static void WriteJsonResponse(NetworkStream stream, int statusCode, object payload)
        {
            string json = Json.Serialize(payload);
            byte[] body = Encoding.UTF8.GetBytes(json);
            WriteRawResponse(stream, statusCode, "application/json; charset=utf-8", body);
        }

        private static void WriteRawResponse(NetworkStream stream, int statusCode, string contentType, byte[] body)
        {
            string reason = StatusText(statusCode);
            string header =
                "HTTP/1.1 " + statusCode + " " + reason + "\r\n" +
                "Content-Type: " + contentType + "\r\n" +
                "Content-Length: " + body.Length + "\r\n" +
                "Connection: close\r\n" +
                "Access-Control-Allow-Origin: *\r\n" +
                "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\n" +
                "Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key, X-GuardPay-Signature\r\n" +
                "X-Content-Type-Options: nosniff\r\n" +
                "X-Frame-Options: SAMEORIGIN\r\n" +
                "Referrer-Policy: strict-origin-when-cross-origin\r\n" +
                "Cache-Control: no-store\r\n" +
                "\r\n";

            byte[] headerBytes = Encoding.UTF8.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            if (body.Length > 0) stream.Write(body, 0, body.Length);
            stream.Flush();
        }

        private static string StatusText(int code)
        {
            switch (code)
            {
                case 200: return "OK";
                case 201: return "Created";
                case 204: return "No Content";
                case 400: return "Bad Request";
                case 401: return "Unauthorized";
                case 403: return "Forbidden";
                case 404: return "Not Found";
                case 409: return "Conflict";
                default: return "Internal Server Error";
            }
        }

        private static void ServeStaticFile(string path, NetworkStream stream)
        {
            if (path == "/" || string.IsNullOrEmpty(path)) path = "/index.html";
            string rel = path.TrimStart('/').Replace('/', Path.DirectorySeparatorChar);
            string fullPath = Path.GetFullPath(Path.Combine(PublicDir, rel));

            if (!fullPath.StartsWith(Path.GetFullPath(PublicDir), StringComparison.OrdinalIgnoreCase) || !File.Exists(fullPath))
            {
                WriteJsonResponse(stream, 404, Dict("error", "Not found"));
                return;
            }

            byte[] bytes = File.ReadAllBytes(fullPath);
            WriteRawResponse(stream, 200, MimeType(fullPath), bytes);
        }

        private static string MimeType(string filePath)
        {
            string ext = Path.GetExtension(filePath).ToLowerInvariant();
            switch (ext)
            {
                case ".html": return "text/html; charset=utf-8";
                case ".css": return "text/css; charset=utf-8";
                case ".js": return "application/javascript; charset=utf-8";
                case ".json": return "application/json; charset=utf-8";
                case ".svg": return "image/svg+xml";
                case ".png": return "image/png";
                case ".ico": return "image/x-icon";
                default: return "application/octet-stream";
            }
        }

        // ==================== API ROUTER ====================

        private static void RouteApi(HttpReq req, NetworkStream stream)
        {
            string p = req.Path;
            string m = req.Method;

            // Health
            if (m == "GET" && p == "/api/health")
            {
                lock (DbLock)
                {
                    WriteJsonResponse(stream, 200, new Dictionary<string, object>
                    {
                        { "status", "ok" },
                        { "service", "GuardPay Purchase Approval & Security API" },
                        { "port", Port },
                        { "uptimeSeconds", (int)(DateTime.UtcNow - StartedAt).TotalSeconds },
                        { "counts", new Dictionary<string, object> {
                            { "users", Db.Users.Count },
                            { "sites", Db.ConnectedSites.Count },
                            { "cards", Db.Cards.Count },
                            { "purchases", Db.Purchases.Count },
                            { "approvalLogs", Db.ApprovalLogs.Count }
                        }}
                    });
                }
                return;
            }

            // Auth endpoints
            if (m == "POST" && p == "/api/auth/register") { HandleRegister(req, stream); return; }
            if (m == "POST" && p == "/api/auth/login") { HandleLogin(req, stream); return; }
            if (m == "POST" && p == "/api/auth/demo") { HandleDemoLogin(req, stream); return; }

            // Webhook receiver (Website -> GuardPay Backend)
            if (m == "POST" && p == "/api/webhooks/events") { HandleIncomingWebhook(req, stream); return; }

            // Merchant Simulator endpoints (acts as the external Website in the architecture diagram)
            if (m == "GET" && p == "/api/merchant-sim/orders") { HandleMerchantOrders(req, stream); return; }
            if (m == "POST" && p == "/api/merchant-sim/callback") { HandleMerchantCallback(req, stream); return; }
            if (m == "POST" && p == "/api/merchant-sim/trigger") { HandleMerchantTrigger(req, stream); return; }

            // All remaining endpoints require JWT authentication
            UserRecord user = AuthenticateRequest(req);
            if (user == null)
            {
                WriteJsonResponse(stream, 401, Dict("error", "Authentication required. Provide Authorization: Bearer <token>."));
                return;
            }

            if (m == "GET" && p == "/api/auth/me")
            {
                WriteJsonResponse(stream, 200, new Dictionary<string, object> { { "user", SanitizeUser(user) } });
                return;
            }

            if (m == "GET" && p == "/api/dashboard") { HandleDashboard(user, stream); return; }
            if (m == "GET" && p == "/api/purchases") { HandleGetPurchases(user, req, stream); return; }
            if (m == "POST" && p == "/api/approvals") { HandleApprovalDecision(user, req, stream, null); return; }
            if (m == "POST" && p.StartsWith("/api/purchases/") && p.EndsWith("/decision"))
            {
                string id = p.Substring("/api/purchases/".Length);
                id = id.Substring(0, id.Length - "/decision".Length);
                HandleApprovalDecision(user, req, stream, id);
                return;
            }

            // Sites
            if (m == "GET" && p == "/api/sites") { HandleGetSites(user, stream); return; }
            if (m == "POST" && p == "/api/sites") { HandleCreateSite(user, req, stream); return; }
            if (m == "DELETE" && p.StartsWith("/api/sites/"))
            {
                string id = p.Substring("/api/sites/".Length);
                HandleDeleteSite(user, id, stream);
                return;
            }

            // Cards
            if (m == "GET" && p == "/api/cards") { HandleGetCards(user, stream); return; }
            if (m == "POST" && p.StartsWith("/api/cards/") && p.EndsWith("/toggle-freeze"))
            {
                string id = p.Substring("/api/cards/".Length);
                id = id.Substring(0, id.Length - "/toggle-freeze".Length);
                HandleToggleCardFreeze(user, id, req, stream);
                return;
            }

            // Security & 2FA
            if (m == "POST" && p == "/api/security/2fa/setup") { Handle2FASetup(user, stream); return; }
            if (m == "POST" && p == "/api/security/2fa/verify") { Handle2FAVerify(user, req, stream); return; }
            if (m == "POST" && p == "/api/security/2fa/disable") { Handle2FADisable(user, req, stream); return; }
            if (m == "GET" && p == "/api/security/2fa/current-code") { Handle2FACurrentCode(user, stream); return; }
            if (m == "PUT" && p == "/api/security/settings") { HandleUpdateSecuritySettings(user, req, stream); return; }

            // Audit Logs
            if (m == "GET" && p == "/api/audit-logs") { HandleGetAuditLogs(user, stream); return; }
            if (m == "POST" && p == "/api/audit-logs/verify") { HandleVerifyAuditLogs(user, stream); return; }

            WriteJsonResponse(stream, 404, Dict("error", "API route not found: " + m + " " + p));
        }

        // ==================== AUTH HANDLERS ====================

        private static void HandleRegister(HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            string name = GetStr(body, "name").Trim();
            string email = GetStr(body, "email").Trim().ToLowerInvariant();
            string password = GetStr(body, "password");

            if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(email) || password.Length < 6)
            {
                WriteJsonResponse(stream, 400, Dict("error", "Name, valid email, and password (min 6 chars) are required."));
                return;
            }

            lock (DbLock)
            {
                if (Db.Users.Any(existing => existing.Email.Equals(email, StringComparison.OrdinalIgnoreCase)))
                {
                    WriteJsonResponse(stream, 409, Dict("error", "An account with this email already exists."));
                    return;
                }

                string userId = "usr_" + CryptoUtil.RandomHex(6);
                UserRecord u = new UserRecord
                {
                    Id = userId,
                    Name = name,
                    Email = email,
                    PasswordHash = CryptoUtil.HashPassword(password),
                    TotpSecret = CryptoUtil.GenerateBase32Secret(),
                    TotpEnabled = false,
                    BiometricEnabled = true,
                    LargeTxThreshold = 250.00,
                    CreatedAt = IsoNow()
                };
                Db.Users.Add(u);

                // Auto-provision a default connected storefront for easy testing
                Db.ConnectedSites.Add(new ConnectedSiteRecord
                {
                    Id = "site_" + CryptoUtil.RandomHex(5),
                    UserId = userId,
                    SiteName = "Amazon Marketplace",
                    Domain = "amazon.com",
                    ApiKey = "gp_live_" + CryptoUtil.RandomHex(12),
                    WebhookSecret = "whsec_" + CryptoUtil.RandomHex(16),
                    CallbackUrl = "http://127.0.0.1:" + Port + "/api/merchant-sim/callback",
                    Status = "connected",
                    ConnectedAt = IsoNow()
                });

                Db.Cards.Add(new CardRecord
                {
                    Id = "card_" + CryptoUtil.RandomHex(5),
                    UserId = userId,
                    Brand = "Visa",
                    Last4 = "4242",
                    ExpMonth = 8,
                    ExpYear = 2029,
                    Nickname = "Primary Debit",
                    Status = "active",
                    AddedVia = "Account Setup",
                    AddedAt = IsoNow()
                });

                SaveDatabaseLocked();
                string token = CryptoUtil.CreateJwt(u.Id, u.Email, JwtSecret, 86400 * 7);
                WriteJsonResponse(stream, 201, new Dictionary<string, object>
                {
                    { "token", token },
                    { "user", SanitizeUser(u) }
                });
            }
        }

        private static void HandleLogin(HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            string email = GetStr(body, "email").Trim().ToLowerInvariant();
            string password = GetStr(body, "password");
            string totpCode = GetStr(body, "totpCode").Trim();

            lock (DbLock)
            {
                UserRecord u = Db.Users.FirstOrDefault(x => x.Email.Equals(email, StringComparison.OrdinalIgnoreCase));
                if (u == null || !CryptoUtil.VerifyPassword(password, u.PasswordHash))
                {
                    WriteJsonResponse(stream, 401, Dict("error", "Invalid email or password."));
                    return;
                }

                if (u.TotpEnabled)
                {
                    if (string.IsNullOrEmpty(totpCode))
                    {
                        WriteJsonResponse(stream, 200, new Dictionary<string, object>
                        {
                            { "requires2FA", true },
                            { "message", "Enter the 6-digit code from your authenticator." }
                        });
                        return;
                    }
                    if (!CryptoUtil.VerifyTotp(u.TotpSecret, totpCode))
                    {
                        WriteJsonResponse(stream, 401, Dict("error", "Invalid 2FA verification code."));
                        return;
                    }
                }

                string token = CryptoUtil.CreateJwt(u.Id, u.Email, JwtSecret, 86400 * 7);
                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "token", token },
                    { "user", SanitizeUser(u) }
                });
            }
        }

        private static void HandleDemoLogin(HttpReq req, NetworkStream stream)
        {
            lock (DbLock)
            {
                UserRecord demo = Db.Users.FirstOrDefault(u => u.Id == "12345");
                if (demo == null)
                {
                    SeedDemoDataLocked();
                    demo = Db.Users.First(u => u.Id == "12345");
                }
                string token = CryptoUtil.CreateJwt(demo.Id, demo.Email, JwtSecret, 86400 * 7);
                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "token", token },
                    { "user", SanitizeUser(demo) }
                });
            }
        }

        // ==================== DASHBOARD & PURCHASES ====================

        private static void HandleDashboard(UserRecord user, NetworkStream stream)
        {
            lock (DbLock)
            {
                List<PurchaseRecord> purchases = Db.Purchases
                    .Where(x => x.UserId == user.Id)
                    .OrderByDescending(x => x.CreatedAt)
                    .ToList();
                List<ConnectedSiteRecord> sites = Db.ConnectedSites
                    .Where(x => x.UserId == user.Id)
                    .OrderByDescending(x => x.ConnectedAt)
                    .ToList();
                List<CardRecord> cards = Db.Cards
                    .Where(x => x.UserId == user.Id)
                    .OrderByDescending(x => x.AddedAt)
                    .ToList();
                List<ApprovalLogRecord> logs = Db.ApprovalLogs
                    .Where(x => x.UserId == user.Id)
                    .OrderByDescending(x => x.ApprovedAt)
                    .ToList();

                int pendingCount = purchases.Count(x => x.Status == "pending");
                int approvedCount = purchases.Count(x => x.Status == "approved");
                int rejectedCount = purchases.Count(x => x.Status == "rejected");
                double protectedVolume = purchases.Where(x => x.Status == "rejected").Sum(x => x.Amount);
                double approvedVolume = purchases.Where(x => x.Status == "approved").Sum(x => x.Amount);

                Dictionary<string, object> chainStatus = VerifyAuditChainLocked(user.Id);

                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "user", SanitizeUser(user) },
                    { "stats", new Dictionary<string, object> {
                        { "pendingCount", pendingCount },
                        { "approvedCount", approvedCount },
                        { "rejectedCount", rejectedCount },
                        { "protectedVolume", Math.Round(protectedVolume, 2) },
                        { "approvedVolume", Math.Round(approvedVolume, 2) },
                        { "connectedSitesCount", sites.Count },
                        { "cardsCount", cards.Count },
                        { "auditIntegrity", chainStatus }
                    }},
                    { "purchases", purchases.Select(p => EnrichPurchaseLocked(p)).ToList() },
                    { "sites", sites },
                    { "cards", cards },
                    { "auditLogs", logs },
                    { "merchantOrders", Db.MerchantOrders.OrderByDescending(o => o.CreatedAt).Take(25).ToList() },
                    { "webhookEndpoint", "http://127.0.0.1:" + Port + "/api/webhooks/events" }
                });
            }
        }

        private static void HandleGetPurchases(UserRecord user, HttpReq req, NetworkStream stream)
        {
            string statusFilter = req.Query.ContainsKey("status") ? req.Query["status"] : "";
            string eventFilter = req.Query.ContainsKey("event") ? req.Query["event"] : "";
            string search = req.Query.ContainsKey("q") ? req.Query["q"].Trim().ToLowerInvariant() : "";

            lock (DbLock)
            {
                IEnumerable<PurchaseRecord> q = Db.Purchases.Where(x => x.UserId == user.Id);
                if (!string.IsNullOrEmpty(statusFilter) && statusFilter != "all")
                {
                    q = q.Where(x => x.Status.Equals(statusFilter, StringComparison.OrdinalIgnoreCase));
                }
                if (!string.IsNullOrEmpty(eventFilter) && eventFilter != "all")
                {
                    q = q.Where(x => x.EventType.Equals(eventFilter, StringComparison.OrdinalIgnoreCase));
                }
                if (!string.IsNullOrEmpty(search))
                {
                    q = q.Where(x =>
                        (x.Merchant ?? "").ToLowerInvariant().Contains(search) ||
                        (x.Id ?? "").ToLowerInvariant().Contains(search) ||
                        (x.EventType ?? "").ToLowerInvariant().Contains(search) ||
                        (x.Description ?? "").ToLowerInvariant().Contains(search));
                }

                List<Dictionary<string, object>> list = q
                    .OrderByDescending(x => x.CreatedAt)
                    .Select(p => EnrichPurchaseLocked(p))
                    .ToList();

                WriteJsonResponse(stream, 200, new Dictionary<string, object> { { "purchases", list } });
            }
        }

        private static Dictionary<string, object> EnrichPurchaseLocked(PurchaseRecord p)
        {
            ApprovalLogRecord log = Db.ApprovalLogs.LastOrDefault(l => l.PurchaseId == p.Id);
            return new Dictionary<string, object>
            {
                { "id", p.Id },
                { "userId", p.UserId },
                { "siteId", p.SiteId },
                { "orderId", p.OrderId },
                { "event", p.EventType },
                { "merchant", p.Merchant },
                { "amount", p.Amount },
                { "currency", p.Currency },
                { "cardLast4", p.CardLast4 },
                { "cardBrand", p.CardBrand },
                { "status", p.Status },
                { "riskLevel", p.RiskLevel },
                { "requiresStepUp", p.RequiresStepUp },
                { "deviceInfo", p.DeviceInfo },
                { "location", p.Location },
                { "description", p.Description },
                { "callbackUrl", p.CallbackUrl },
                { "callbackStatus", p.CallbackStatus },
                { "signatureVerified", p.SignatureVerified },
                { "createdAt", p.CreatedAt },
                { "updatedAt", p.UpdatedAt },
                { "approvalSignature", log != null ? log.Signature : null },
                { "verificationMethod", log != null ? log.VerificationMethod : null },
                { "approvedAt", log != null ? log.ApprovedAt : null }
            };
        }

        // ==================== WEBHOOK RECEIVER ====================

        private static void HandleIncomingWebhook(HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            if (body == null || body.Count == 0)
            {
                WriteJsonResponse(stream, 400, Dict("error", "Invalid JSON webhook payload."));
                return;
            }

            string eventType = GetStr(body, "event");
            if (string.IsNullOrEmpty(eventType)) eventType = "purchase_pending";

            string merchant = GetStr(body, "merchant");
            if (string.IsNullOrEmpty(merchant)) merchant = "Connected Merchant";

            double amount = GetDouble(body, "amount", 0.0);
            string currency = GetStr(body, "currency");
            if (string.IsNullOrEmpty(currency)) currency = "USD";

            string requestedUserId = GetStr(body, "userId");
            string apiKey = req.Headers.ContainsKey("X-API-Key") ? req.Headers["X-API-Key"] : GetStr(body, "apiKey");
            string incomingSig = req.Headers.ContainsKey("X-GuardPay-Signature") ? req.Headers["X-GuardPay-Signature"] : "";

            UserRecord jwtUser = AuthenticateRequest(req);
            PurchaseRecord created = null;
            string targetUserId = null;
            bool sigVerified = false;
            MerchantOrderRecord simOrder = null;

            lock (DbLock)
            {
                ConnectedSiteRecord site = null;
                if (!string.IsNullOrEmpty(apiKey))
                {
                    site = Db.ConnectedSites.FirstOrDefault(s => s.ApiKey == apiKey);
                }

                UserRecord targetUser = null;
                if (site != null)
                {
                    targetUser = Db.Users.FirstOrDefault(u => u.Id == site.UserId);
                    if (!string.IsNullOrEmpty(incomingSig))
                    {
                        string expected = "sha256=" + CryptoUtil.HmacSha256Hex(req.Body, site.WebhookSecret);
                        sigVerified = CryptoUtil.ConstantTimeEquals(incomingSig.Trim(), expected);
                    }
                    else
                    {
                        sigVerified = true; // Trusted API key auth
                    }
                }
                else if (jwtUser != null)
                {
                    targetUser = Db.Users.FirstOrDefault(u => u.Id == jwtUser.Id);
                    site = Db.ConnectedSites.FirstOrDefault(s => s.UserId == targetUser.Id);
                    sigVerified = true;
                }
                else if (!string.IsNullOrEmpty(requestedUserId))
                {
                    targetUser = Db.Users.FirstOrDefault(u => u.Id == requestedUserId || u.Email.Equals(requestedUserId, StringComparison.OrdinalIgnoreCase));
                    if (targetUser != null)
                    {
                        site = Db.ConnectedSites.FirstOrDefault(s => s.UserId == targetUser.Id);
                    }
                }

                if (targetUser == null)
                {
                    WriteJsonResponse(stream, 404, Dict("error", "No matching user found for userId or X-API-Key."));
                    return;
                }

                targetUserId = targetUser.Id;
                string orderId = GetStr(body, "orderId");
                if (string.IsNullOrEmpty(orderId)) orderId = "ord_" + CryptoUtil.RandomHex(5);

                string cardLast4 = GetStr(body, "cardLast4");
                string cardBrand = GetStr(body, "cardBrand");
                if (string.IsNullOrEmpty(cardBrand)) cardBrand = "Visa";
                if (string.IsNullOrEmpty(cardLast4))
                {
                    CardRecord firstCard = Db.Cards.FirstOrDefault(c => c.UserId == targetUser.Id);
                    cardLast4 = firstCard != null ? firstCard.Last4 : "4242";
                }

                string riskLevel = "low";
                bool requiresStepUp = false;
                if (amount >= targetUser.LargeTxThreshold || eventType == "large_transaction")
                {
                    riskLevel = "high";
                    requiresStepUp = true;
                    if (eventType == "purchase_pending" && amount >= targetUser.LargeTxThreshold)
                    {
                        eventType = "large_transaction";
                    }
                }
                else if (eventType == "new_device_login" || eventType == "card_added" || eventType == "account_change")
                {
                    riskLevel = "medium";
                    requiresStepUp = (eventType == "new_device_login");
                }
                else if (eventType == "subscription_started")
                {
                    riskLevel = amount >= 100 ? "medium" : "low";
                }

                string callbackUrl = GetStr(body, "callbackUrl");
                if (string.IsNullOrEmpty(callbackUrl) && site != null)
                {
                    callbackUrl = site.CallbackUrl;
                }
                if (string.IsNullOrEmpty(callbackUrl))
                {
                    callbackUrl = "http://127.0.0.1:" + Port + "/api/merchant-sim/callback";
                }

                string purchaseId = "pur_" + CryptoUtil.RandomHex(5);
                string cardId = null;

                // If card_added event, automatically insert into Cards table as pending_review
                if (eventType == "card_added")
                {
                    cardId = "card_" + CryptoUtil.RandomHex(5);
                    Db.Cards.Add(new CardRecord
                    {
                        Id = cardId,
                        UserId = targetUser.Id,
                        Brand = cardBrand,
                        Last4 = cardLast4,
                        ExpMonth = 11,
                        ExpYear = 2029,
                        Nickname = merchant + " Card",
                        Status = "pending_review",
                        AddedVia = merchant,
                        AddedAt = IsoNow()
                    });
                }

                string description = GetStr(body, "description");
                if (string.IsNullOrEmpty(description))
                {
                    description = BuildDefaultDescription(eventType, merchant, amount, currency, cardBrand, cardLast4);
                }

                created = new PurchaseRecord
                {
                    Id = purchaseId,
                    UserId = targetUser.Id,
                    SiteId = site != null ? site.Id : "",
                    OrderId = orderId,
                    EventType = eventType,
                    Merchant = merchant,
                    Amount = Math.Round(amount, 2),
                    Currency = currency,
                    CardLast4 = cardLast4,
                    CardBrand = cardBrand,
                    LinkedCardId = cardId,
                    Status = "pending",
                    RiskLevel = riskLevel,
                    RequiresStepUp = requiresStepUp,
                    DeviceInfo = GetStr(body, "device", "Chrome 131 on Windows 11"),
                    Location = GetStr(body, "location", "San Francisco, US"),
                    Description = description,
                    CallbackUrl = callbackUrl,
                    CallbackStatus = "awaiting_user_decision",
                    SignatureVerified = sigVerified,
                    CreatedAt = IsoNow(),
                    UpdatedAt = IsoNow()
                };
                Db.Purchases.Add(created);

                // Track in Merchant Simulator order board if callback points to our local simulator
                if (callbackUrl.IndexOf("/api/merchant-sim/callback", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    simOrder = new MerchantOrderRecord
                    {
                        OrderId = orderId,
                        PurchaseId = purchaseId,
                        EventType = eventType,
                        Merchant = merchant,
                        Amount = created.Amount,
                        Currency = currency,
                        WebsiteStatus = "awaiting_approval",
                        Description = description,
                        WebhookRequestJson = req.Body,
                        CallbackPayloadJson = "",
                        SignatureValid = false,
                        CreatedAt = created.CreatedAt,
                        UpdatedAt = created.UpdatedAt
                    };
                    Db.MerchantOrders.Add(simOrder);
                }

                SaveDatabaseLocked();
            }

            // Broadcast real-time push notification to GuardPay web app
            Dictionary<string, object> enriched;
            lock (DbLock) { enriched = EnrichPurchaseLocked(created); }
            BroadcastSse("user:" + targetUserId, "new_approval_request", enriched);
            if (simOrder != null)
            {
                BroadcastSse("merchant", "order_created", simOrder);
            }

            WriteJsonResponse(stream, 201, new Dictionary<string, object>
            {
                { "purchaseId", created.Id },
                { "orderId", created.OrderId },
                { "status", created.Status },
                { "event", created.EventType },
                { "riskLevel", created.RiskLevel },
                { "requiresStepUp", created.RequiresStepUp },
                { "signatureVerified", created.SignatureVerified },
                { "receivedAt", created.CreatedAt }
            });
        }

        private static string BuildDefaultDescription(string ev, string merchant, double amount, string cur, string brand, string last4)
        {
            string money = "$" + amount.ToString("0.00", CultureInfo.InvariantCulture);
            switch (ev)
            {
                case "card_added": return "New " + brand + " card ending in " + last4 + " added on " + merchant;
                case "subscription_started": return "Recurring subscription started at " + merchant + " (" + money + "/mo)";
                case "large_transaction": return "High-value transaction alert: " + money + " at " + merchant;
                case "new_device_login": return "New device sign-in detected on " + merchant;
                case "account_change": return "Sensitive account security change requested on " + merchant;
                default: return merchant + " purchase: " + money + " (" + brand + " •••• " + last4 + ")";
            }
        }

        // ==================== APPROVAL / REJECTION HANDLER ====================

        private static void HandleApprovalDecision(UserRecord user, HttpReq req, NetworkStream stream, string routePurchaseId)
        {
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            string purchaseId = !string.IsNullOrEmpty(routePurchaseId) ? routePurchaseId : GetStr(body, "purchaseId");
            string action = GetStr(body, "action").Trim().ToLowerInvariant();
            string totpCode = GetStr(body, "totpCode").Trim();
            string verificationMethod = GetStr(body, "verificationMethod").Trim();
            if (string.IsNullOrEmpty(verificationMethod)) verificationMethod = "standard";

            if (string.IsNullOrEmpty(purchaseId) || (action != "approve" && action != "reject"))
            {
                WriteJsonResponse(stream, 400, Dict("error", "purchaseId and action ('approve' or 'reject') are required."));
                return;
            }

            PurchaseRecord purchase = null;
            ApprovalLogRecord logEntry = null;
            ConnectedSiteRecord site = null;
            string callbackUrl = null;
            string webhookSecret = SigningKey;

            lock (DbLock)
            {
                purchase = Db.Purchases.FirstOrDefault(p => p.Id == purchaseId && p.UserId == user.Id);
                if (purchase == null)
                {
                    WriteJsonResponse(stream, 404, Dict("error", "Purchase / event not found."));
                    return;
                }
                if (purchase.Status != "pending")
                {
                    WriteJsonResponse(stream, 409, Dict("error", "This request has already been " + purchase.Status + "."));
                    return;
                }

                // Step-up security check when approving high-risk / large transactions
                UserRecord liveUser = Db.Users.First(u => u.Id == user.Id);
                if (action == "approve" && purchase.RequiresStepUp)
                {
                    if (liveUser.TotpEnabled)
                    {
                        if (string.IsNullOrEmpty(totpCode) || !CryptoUtil.VerifyTotp(liveUser.TotpSecret, totpCode))
                        {
                            WriteJsonResponse(stream, 403, new Dictionary<string, object>
                            {
                                { "error", "2FA verification required to approve this high-risk transaction." },
                                { "requiresStepUp", true },
                                { "stepUpType", "totp_2fa" }
                            });
                            return;
                        }
                        verificationMethod = "totp_2fa";
                    }
                    else if (liveUser.BiometricEnabled && verificationMethod == "standard")
                    {
                        WriteJsonResponse(stream, 403, new Dictionary<string, object>
                        {
                            { "error", "Biometric / security confirmation required for high-risk transactions." },
                            { "requiresStepUp", true },
                            { "stepUpType", "biometric" }
                        });
                        return;
                    }
                }

                string newStatus = action == "approve" ? "approved" : "rejected";
                string now = IsoNow();
                purchase.Status = newStatus;
                purchase.UpdatedAt = now;

                // Update linked card if this was a card_added event
                if (!string.IsNullOrEmpty(purchase.LinkedCardId))
                {
                    CardRecord card = Db.Cards.FirstOrDefault(c => c.Id == purchase.LinkedCardId);
                    if (card != null)
                    {
                        card.Status = action == "approve" ? "active" : "frozen";
                    }
                }

                site = Db.ConnectedSites.FirstOrDefault(s => s.Id == purchase.SiteId);
                if (site != null && !string.IsNullOrEmpty(site.WebhookSecret))
                {
                    webhookSecret = site.WebhookSecret;
                }
                callbackUrl = purchase.CallbackUrl;

                // Cryptographic transaction signature & tamper-evident hash chain
                logEntry = AppendAuditLogLocked(user.Id, purchase.Id, purchase.Merchant, purchase.Amount, action, verificationMethod, req.RemoteIp, now);
                SaveDatabaseLocked();
            }

            // Deliver real outbound HTTP callback to the connected Website!
            string callbackStatus = "no_callback_url";
            if (!string.IsNullOrEmpty(callbackUrl))
            {
                Dictionary<string, object> cbPayload = new Dictionary<string, object>
                {
                    { "purchaseId", purchase.Id },
                    { "orderId", purchase.OrderId },
                    { "event", purchase.EventType },
                    { "action", action },
                    { "status", purchase.Status },
                    { "merchant", purchase.Merchant },
                    { "amount", purchase.Amount },
                    { "currency", purchase.Currency },
                    { "verificationMethod", logEntry.VerificationMethod },
                    { "signature", logEntry.Signature },
                    { "approvedAt", logEntry.ApprovedAt }
                };
                string cbJson = Json.Serialize(cbPayload);
                string cbSig = "sha256=" + CryptoUtil.HmacSha256Hex(cbJson, webhookSecret);
                callbackStatus = DeliverWebhookCallback(callbackUrl, cbJson, cbSig);

                lock (DbLock)
                {
                    purchase.CallbackStatus = callbackStatus;
                    SaveDatabaseLocked();
                }
            }

            Dictionary<string, object> enriched;
            lock (DbLock) { enriched = EnrichPurchaseLocked(purchase); }
            BroadcastSse("user:" + user.Id, "approval_updated", enriched);

            WriteJsonResponse(stream, 200, new Dictionary<string, object>
            {
                { "purchase", enriched },
                { "approvalLog", logEntry },
                { "callbackStatus", callbackStatus }
            });
        }

        private static string DeliverWebhookCallback(string url, string jsonBody, string signatureHeader)
        {
            try
            {
                HttpWebRequest webReq = (HttpWebRequest)WebRequest.Create(url);
                webReq.Method = "POST";
                webReq.ContentType = "application/json";
                webReq.Timeout = 3000;
                webReq.Headers["X-GuardPay-Signature"] = signatureHeader;
                webReq.Headers["X-GuardPay-Event"] = "approval.decision";

                byte[] bytes = Encoding.UTF8.GetBytes(jsonBody);
                webReq.ContentLength = bytes.Length;
                using (Stream reqStream = webReq.GetRequestStream())
                {
                    reqStream.Write(bytes, 0, bytes.Length);
                }

                using (HttpWebResponse resp = (HttpWebResponse)webReq.GetResponse())
                {
                    return ((int)resp.StatusCode) + " " + resp.StatusDescription;
                }
            }
            catch (Exception ex)
            {
                return "Delivery failed: " + ex.Message;
            }
        }

        // ==================== CONNECTED SITES & CARDS ====================

        private static void HandleGetSites(UserRecord user, NetworkStream stream)
        {
            lock (DbLock)
            {
                List<ConnectedSiteRecord> sites = Db.ConnectedSites
                    .Where(s => s.UserId == user.Id)
                    .OrderByDescending(s => s.ConnectedAt)
                    .ToList();
                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "sites", sites },
                    { "webhookEndpoint", "http://127.0.0.1:" + Port + "/api/webhooks/events" }
                });
            }
        }

        private static void HandleCreateSite(UserRecord user, HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            string siteName = GetStr(body, "siteName").Trim();
            string domain = GetStr(body, "domain").Trim();
            string callbackUrl = GetStr(body, "callbackUrl").Trim();

            if (string.IsNullOrEmpty(siteName) || string.IsNullOrEmpty(domain))
            {
                WriteJsonResponse(stream, 400, Dict("error", "Site name and domain are required."));
                return;
            }
            if (string.IsNullOrEmpty(callbackUrl))
            {
                callbackUrl = "http://127.0.0.1:" + Port + "/api/merchant-sim/callback";
            }

            ConnectedSiteRecord site = new ConnectedSiteRecord
            {
                Id = "site_" + CryptoUtil.RandomHex(5),
                UserId = user.Id,
                SiteName = siteName,
                Domain = domain,
                ApiKey = "gp_live_" + CryptoUtil.RandomHex(12),
                WebhookSecret = "whsec_" + CryptoUtil.RandomHex(16),
                CallbackUrl = callbackUrl,
                Status = "connected",
                ConnectedAt = IsoNow()
            };

            lock (DbLock)
            {
                Db.ConnectedSites.Add(site);
                SaveDatabaseLocked();
            }

            WriteJsonResponse(stream, 201, new Dictionary<string, object> { { "site", site } });
        }

        private static void HandleDeleteSite(UserRecord user, string siteId, NetworkStream stream)
        {
            lock (DbLock)
            {
                ConnectedSiteRecord site = Db.ConnectedSites.FirstOrDefault(s => s.Id == siteId && s.UserId == user.Id);
                if (site == null)
                {
                    WriteJsonResponse(stream, 404, Dict("error", "Connected website not found."));
                    return;
                }
                Db.ConnectedSites.Remove(site);
                SaveDatabaseLocked();
            }
            WriteJsonResponse(stream, 200, Dict("deleted", true));
        }

        private static void HandleGetCards(UserRecord user, NetworkStream stream)
        {
            lock (DbLock)
            {
                List<CardRecord> cards = Db.Cards
                    .Where(c => c.UserId == user.Id)
                    .OrderByDescending(c => c.AddedAt)
                    .ToList();
                WriteJsonResponse(stream, 200, new Dictionary<string, object> { { "cards", cards } });
            }
        }

        private static void HandleToggleCardFreeze(UserRecord user, string cardId, HttpReq req, NetworkStream stream)
        {
            CardRecord card;
            ApprovalLogRecord log;
            lock (DbLock)
            {
                card = Db.Cards.FirstOrDefault(c => c.Id == cardId && c.UserId == user.Id);
                if (card == null)
                {
                    WriteJsonResponse(stream, 404, Dict("error", "Card not found."));
                    return;
                }
                bool freeze = card.Status != "frozen";
                card.Status = freeze ? "frozen" : "active";
                log = AppendAuditLogLocked(user.Id, card.Id, card.Brand + " •••• " + card.Last4, 0, freeze ? "card_freeze" : "card_unfreeze", "standard", req.RemoteIp, IsoNow());
                SaveDatabaseLocked();
            }
            WriteJsonResponse(stream, 200, new Dictionary<string, object> { { "card", card }, { "auditLog", log } });
        }

        // ==================== SECURITY & 2FA ====================

        private static void Handle2FASetup(UserRecord user, NetworkStream stream)
        {
            lock (DbLock)
            {
                UserRecord live = Db.Users.First(u => u.Id == user.Id);
                if (string.IsNullOrEmpty(live.TotpSecret))
                {
                    live.TotpSecret = CryptoUtil.GenerateBase32Secret();
                    SaveDatabaseLocked();
                }
                string otpauth = "otpauth://totp/GuardPay:" + Uri.EscapeDataString(live.Email) + "?secret=" + live.TotpSecret + "&issuer=GuardPay&digits=6&period=30";
                string currentCode = CryptoUtil.ComputeTotp(live.TotpSecret, DateTime.UtcNow);
                int secondsRemaining = 30 - (int)(CryptoUtil.UnixTimeSeconds(DateTime.UtcNow) % 30);

                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "secret", live.TotpSecret },
                    { "otpauthUri", otpauth },
                    { "totpEnabled", live.TotpEnabled },
                    { "currentTestCode", currentCode },
                    { "secondsRemaining", secondsRemaining }
                });
            }
        }

        private static void Handle2FAVerify(UserRecord user, HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            string code = GetStr(body, "code").Trim();

            lock (DbLock)
            {
                UserRecord live = Db.Users.First(u => u.Id == user.Id);
                if (!CryptoUtil.VerifyTotp(live.TotpSecret, code))
                {
                    WriteJsonResponse(stream, 400, Dict("error", "Invalid 6-digit TOTP code. Please check your authenticator and try again."));
                    return;
                }
                live.TotpEnabled = true;
                SaveDatabaseLocked();
                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "totpEnabled", true },
                    { "user", SanitizeUser(live) }
                });
            }
        }

        private static void Handle2FADisable(UserRecord user, HttpReq req, NetworkStream stream)
        {
            lock (DbLock)
            {
                UserRecord live = Db.Users.First(u => u.Id == user.Id);
                live.TotpEnabled = false;
                SaveDatabaseLocked();
                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "totpEnabled", false },
                    { "user", SanitizeUser(live) }
                });
            }
        }

        private static void Handle2FACurrentCode(UserRecord user, NetworkStream stream)
        {
            lock (DbLock)
            {
                UserRecord live = Db.Users.First(u => u.Id == user.Id);
                string code = CryptoUtil.ComputeTotp(live.TotpSecret, DateTime.UtcNow);
                int secondsRemaining = 30 - (int)(CryptoUtil.UnixTimeSeconds(DateTime.UtcNow) % 30);
                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "code", code },
                    { "secondsRemaining", secondsRemaining },
                    { "totpEnabled", live.TotpEnabled }
                });
            }
        }

        private static void HandleUpdateSecuritySettings(UserRecord user, HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            lock (DbLock)
            {
                UserRecord live = Db.Users.First(u => u.Id == user.Id);
                if (body.ContainsKey("largeTxThreshold"))
                {
                    double val = GetDouble(body, "largeTxThreshold", live.LargeTxThreshold);
                    if (val >= 10 && val <= 1000000) live.LargeTxThreshold = Math.Round(val, 2);
                }
                if (body.ContainsKey("biometricEnabled"))
                {
                    live.BiometricEnabled = Convert.ToBoolean(body["biometricEnabled"]);
                }
                SaveDatabaseLocked();
                WriteJsonResponse(stream, 200, new Dictionary<string, object> { { "user", SanitizeUser(live) } });
            }
        }

        // ==================== AUDIT LOGS ====================

        private static void HandleGetAuditLogs(UserRecord user, NetworkStream stream)
        {
            lock (DbLock)
            {
                List<ApprovalLogRecord> logs = Db.ApprovalLogs
                    .Where(l => l.UserId == user.Id)
                    .OrderByDescending(l => l.ApprovedAt)
                    .ToList();
                Dictionary<string, object> integrity = VerifyAuditChainLocked(user.Id);
                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "logs", logs },
                    { "integrity", integrity }
                });
            }
        }

        private static void HandleVerifyAuditLogs(UserRecord user, NetworkStream stream)
        {
            lock (DbLock)
            {
                WriteJsonResponse(stream, 200, VerifyAuditChainLocked(user.Id));
            }
        }

        private static ApprovalLogRecord AppendAuditLogLocked(string userId, string purchaseId, string merchant, double amount, string action, string verificationMethod, string ip, string timestamp)
        {
            ApprovalLogRecord prev = Db.ApprovalLogs.LastOrDefault(l => l.UserId == userId);
            string prevHash = prev != null ? prev.EntryHash : "0000000000000000000000000000000000000000000000000000000000000000";

            string canonical = string.Format(CultureInfo.InvariantCulture, "{0}|{1}|{2}|{3:0.00}|{4}|{5}|{6}|{7}",
                purchaseId, userId, merchant, amount, action, verificationMethod, timestamp, prevHash);

            string signature = CryptoUtil.HmacSha256Hex(canonical, SigningKey);
            string entryHash = CryptoUtil.Sha256Hex(canonical + "|" + signature);

            ApprovalLogRecord rec = new ApprovalLogRecord
            {
                Id = "log_" + CryptoUtil.RandomHex(5),
                PurchaseId = purchaseId,
                UserId = userId,
                Merchant = merchant,
                Amount = Math.Round(amount, 2),
                Action = action,
                VerificationMethod = verificationMethod,
                Signature = signature,
                PrevHash = prevHash,
                EntryHash = entryHash,
                IpAddress = ip,
                ApprovedAt = timestamp
            };
            Db.ApprovalLogs.Add(rec);
            return rec;
        }

        private static Dictionary<string, object> VerifyAuditChainLocked(string userId)
        {
            List<ApprovalLogRecord> logs = Db.ApprovalLogs.Where(l => l.UserId == userId).ToList();
            string expectedPrev = "0000000000000000000000000000000000000000000000000000000000000000";
            bool valid = true;
            string brokenId = null;

            foreach (ApprovalLogRecord l in logs)
            {
                if (l.PrevHash != expectedPrev)
                {
                    valid = false;
                    brokenId = l.Id;
                    break;
                }
                string canonical = string.Format(CultureInfo.InvariantCulture, "{0}|{1}|{2}|{3:0.00}|{4}|{5}|{6}|{7}",
                    l.PurchaseId, l.UserId, l.Merchant, l.Amount, l.Action, l.VerificationMethod, l.ApprovedAt, l.PrevHash);
                string expectedSig = CryptoUtil.HmacSha256Hex(canonical, SigningKey);
                string expectedHash = CryptoUtil.Sha256Hex(canonical + "|" + expectedSig);
                if (l.Signature != expectedSig || l.EntryHash != expectedHash)
                {
                    valid = false;
                    brokenId = l.Id;
                    break;
                }
                expectedPrev = l.EntryHash;
            }

            return new Dictionary<string, object>
            {
                { "valid", valid },
                { "checkedCount", logs.Count },
                { "brokenLogId", brokenId },
                { "verifiedAt", IsoNow() }
            };
        }

        // ==================== MERCHANT WEBSITE SIMULATOR ====================

        private static void HandleMerchantOrders(HttpReq req, NetworkStream stream)
        {
            lock (DbLock)
            {
                List<MerchantOrderRecord> orders = Db.MerchantOrders.OrderByDescending(o => o.CreatedAt).Take(30).ToList();
                WriteJsonResponse(stream, 200, new Dictionary<string, object>
                {
                    { "orders", orders },
                    { "callbackEndpoint", "http://127.0.0.1:" + Port + "/api/merchant-sim/callback" }
                });
            }
        }

        private static void HandleMerchantCallback(HttpReq req, NetworkStream stream)
        {
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            string purchaseId = GetStr(body, "purchaseId");
            string orderId = GetStr(body, "orderId");
            string action = GetStr(body, "action");
            string ev = GetStr(body, "event");
            string incomingSig = req.Headers.ContainsKey("X-GuardPay-Signature") ? req.Headers["X-GuardPay-Signature"] : "";

            MerchantOrderRecord updated = null;
            lock (DbLock)
            {
                MerchantOrderRecord order = Db.MerchantOrders.FirstOrDefault(o =>
                    (!string.IsNullOrEmpty(purchaseId) && o.PurchaseId == purchaseId) ||
                    (!string.IsNullOrEmpty(orderId) && o.OrderId == orderId));

                // Verify HMAC signature against matching site's webhook secret
                bool sigOk = false;
                PurchaseRecord p = Db.Purchases.FirstOrDefault(x => x.Id == purchaseId);
                string secret = SigningKey;
                if (p != null)
                {
                    ConnectedSiteRecord site = Db.ConnectedSites.FirstOrDefault(s => s.Id == p.SiteId);
                    if (site != null && !string.IsNullOrEmpty(site.WebhookSecret)) secret = site.WebhookSecret;
                }
                if (!string.IsNullOrEmpty(incomingSig))
                {
                    string expected = "sha256=" + CryptoUtil.HmacSha256Hex(req.Body, secret);
                    sigOk = CryptoUtil.ConstantTimeEquals(incomingSig.Trim(), expected);
                }

                if (order == null)
                {
                    order = new MerchantOrderRecord
                    {
                        OrderId = string.IsNullOrEmpty(orderId) ? "ord_" + CryptoUtil.RandomHex(4) : orderId,
                        PurchaseId = purchaseId,
                        EventType = ev,
                        Merchant = GetStr(body, "merchant", "Merchant Store"),
                        Amount = GetDouble(body, "amount", 0),
                        Currency = GetStr(body, "currency", "USD"),
                        CreatedAt = IsoNow()
                    };
                    Db.MerchantOrders.Add(order);
                }

                order.WebsiteStatus = MapWebsiteStatus(ev, action);
                order.CallbackPayloadJson = req.Body;
                order.SignatureValid = sigOk;
                order.UpdatedAt = IsoNow();
                updated = order;
                SaveDatabaseLocked();
            }

            BroadcastSse("merchant", "order_updated", updated);
            WriteJsonResponse(stream, 200, new Dictionary<string, object>
            {
                { "received", true },
                { "websiteStatus", updated.WebsiteStatus },
                { "signatureValid", updated.SignatureValid }
            });
        }

        private static void HandleMerchantTrigger(HttpReq req, NetworkStream stream)
        {
            // Convenience endpoint used by the Merchant Simulator page: signs the webhook with the connected site's secret
            // and dispatches it through the real webhook receiver!
            Dictionary<string, object> body = ParseJsonObject(req.Body);
            string userId = GetStr(body, "userId", "12345");
            string apiKey = GetStr(body, "apiKey");
            string secret = "";

            lock (DbLock)
            {
                ConnectedSiteRecord site = null;
                if (!string.IsNullOrEmpty(apiKey))
                {
                    site = Db.ConnectedSites.FirstOrDefault(s => s.ApiKey == apiKey);
                }
                else
                {
                    site = Db.ConnectedSites.FirstOrDefault(s => s.UserId == userId);
                }
                if (site != null)
                {
                    apiKey = site.ApiKey;
                    secret = site.WebhookSecret;
                }
            }

            // Forward over real HTTP to /api/webhooks/events so the webhook signature path is genuinely exercised!
            try
            {
                string payloadJson = req.Body;
                HttpWebRequest webReq = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + Port + "/api/webhooks/events");
                webReq.Method = "POST";
                webReq.ContentType = "application/json";
                webReq.Timeout = 4000;
                if (!string.IsNullOrEmpty(apiKey)) webReq.Headers["X-API-Key"] = apiKey;
                if (!string.IsNullOrEmpty(secret)) webReq.Headers["X-GuardPay-Signature"] = "sha256=" + CryptoUtil.HmacSha256Hex(payloadJson, secret);

                byte[] bytes = Encoding.UTF8.GetBytes(payloadJson);
                webReq.ContentLength = bytes.Length;
                using (Stream s = webReq.GetRequestStream()) s.Write(bytes, 0, bytes.Length);

                using (HttpWebResponse resp = (HttpWebResponse)webReq.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream()))
                {
                    string respText = sr.ReadToEnd();
                    WriteRawResponse(stream, (int)resp.StatusCode, "application/json; charset=utf-8", Encoding.UTF8.GetBytes(respText));
                }
            }
            catch (WebException wex)
            {
                string errText = wex.Message;
                if (wex.Response != null)
                {
                    using (StreamReader sr = new StreamReader(wex.Response.GetResponseStream())) errText = sr.ReadToEnd();
                }
                WriteJsonResponse(stream, 400, Dict("error", errText));
            }
        }

        private static string MapWebsiteStatus(string ev, string action)
        {
            bool approved = action == "approve";
            switch (ev)
            {
                case "card_added": return approved ? "card_verified" : "card_blocked";
                case "subscription_started": return approved ? "subscription_active" : "subscription_cancelled";
                case "new_device_login": return approved ? "session_trusted" : "session_revoked";
                case "account_change": return approved ? "change_applied" : "change_blocked";
                default: return approved ? "completed" : "cancelled";
            }
        }

        // ==================== AUTH HELPERS & DB SEEDING ====================

        private static UserRecord AuthenticateRequest(HttpReq req)
        {
            string token = ExtractBearerToken(req);
            if (string.IsNullOrEmpty(token)) return null;
            Dictionary<string, object> claims = CryptoUtil.VerifyJwt(token, JwtSecret);
            if (claims == null) return null;
            string userId = GetStr(claims, "sub");
            lock (DbLock)
            {
                return Db.Users.FirstOrDefault(u => u.Id == userId);
            }
        }

        private static string ExtractBearerToken(HttpReq req)
        {
            if (!req.Headers.ContainsKey("Authorization")) return null;
            string auth = req.Headers["Authorization"].Trim();
            if (auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                return auth.Substring(7).Trim();
            }
            return null;
        }

        private static Dictionary<string, object> SanitizeUser(UserRecord u)
        {
            return new Dictionary<string, object>
            {
                { "id", u.Id },
                { "name", u.Name },
                { "email", u.Email },
                { "totpEnabled", u.TotpEnabled },
                { "biometricEnabled", u.BiometricEnabled },
                { "largeTxThreshold", u.LargeTxThreshold },
                { "createdAt", u.CreatedAt }
            };
        }

        private static void LoadOrSeedDatabase()
        {
            lock (DbLock)
            {
                if (File.Exists(DataFile))
                {
                    try
                    {
                        string text = File.ReadAllText(DataFile, Encoding.UTF8);
                        DatabaseModel loaded = Json.Deserialize<DatabaseModel>(text);
                        if (loaded != null && loaded.Users != null && loaded.Users.Count > 0)
                        {
                            Db = loaded;
                            return;
                        }
                    }
                    catch { }
                }
                SeedDemoDataLocked();
            }
        }

        private static void SeedDemoDataLocked()
        {
            Db = new DatabaseModel();
            string created = DateTime.UtcNow.AddDays(-12).ToString("o");

            UserRecord demo = new UserRecord
            {
                Id = "12345",
                Name = "Alex Rivera",
                Email = "demo@guardpay.app",
                PasswordHash = CryptoUtil.HashPassword("GuardPay2026!"),
                TotpSecret = "JBSWY3DPEHPK3PXP",
                TotpEnabled = false,
                BiometricEnabled = true,
                LargeTxThreshold = 250.00,
                CreatedAt = created
            };
            Db.Users.Add(demo);

            ConnectedSiteRecord amazon = new ConnectedSiteRecord
            {
                Id = "site_amz01",
                UserId = "12345",
                SiteName = "Amazon Marketplace",
                Domain = "amazon.com",
                ApiKey = "gp_live_amz_94827163540a",
                WebhookSecret = "whsec_amz_7c91e3a4b5d2f6081234567890abcdef",
                CallbackUrl = "http://127.0.0.1:" + Port + "/api/merchant-sim/callback",
                Status = "connected",
                ConnectedAt = DateTime.UtcNow.AddDays(-10).ToString("o")
            };
            ConnectedSiteRecord apple = new ConnectedSiteRecord
            {
                Id = "site_apl02",
                UserId = "12345",
                SiteName = "Apple Online Store",
                Domain = "apple.com",
                ApiKey = "gp_live_apl_61938274651b",
                WebhookSecret = "whsec_apl_3a1f9c8e7d6b543210fedcba98765432",
                CallbackUrl = "http://127.0.0.1:" + Port + "/api/merchant-sim/callback",
                Status = "connected",
                ConnectedAt = DateTime.UtcNow.AddDays(-6).ToString("o")
            };
            ConnectedSiteRecord figma = new ConnectedSiteRecord
            {
                Id = "site_fig03",
                UserId = "12345",
                SiteName = "Figma Billing",
                Domain = "figma.com",
                ApiKey = "gp_live_fig_48291038472c",
                WebhookSecret = "whsec_fig_5b8d2e9f1a4c6e8091a2b3c4d5e6f708",
                CallbackUrl = "http://127.0.0.1:" + Port + "/api/merchant-sim/callback",
                Status = "connected",
                ConnectedAt = DateTime.UtcNow.AddDays(-3).ToString("o")
            };
            Db.ConnectedSites.Add(amazon);
            Db.ConnectedSites.Add(apple);
            Db.ConnectedSites.Add(figma);

            Db.Cards.Add(new CardRecord
            {
                Id = "card_v4242",
                UserId = "12345",
                Brand = "Visa",
                Last4 = "4242",
                ExpMonth = 9,
                ExpYear = 2028,
                Nickname = "Sapphire Preferred",
                Status = "active",
                AddedVia = "Amazon Marketplace",
                AddedAt = DateTime.UtcNow.AddDays(-10).ToString("o")
            });
            Db.Cards.Add(new CardRecord
            {
                Id = "card_m9104",
                UserId = "12345",
                Brand = "Mastercard",
                Last4 = "9104",
                ExpMonth = 4,
                ExpYear = 2027,
                Nickname = "Business World Elite",
                Status = "active",
                AddedVia = "Apple Online Store",
                AddedAt = DateTime.UtcNow.AddDays(-5).ToString("o")
            });

            // Historical approved & rejected items with valid hash-chained audit logs
            string t1 = DateTime.UtcNow.AddHours(-18).ToString("o");
            Db.Purchases.Add(new PurchaseRecord
            {
                Id = "pur_hist01",
                UserId = "12345",
                SiteId = amazon.Id,
                OrderId = "ord_88102",
                EventType = "purchase_pending",
                Merchant = "Amazon",
                Amount = 64.50,
                Currency = "USD",
                CardLast4 = "4242",
                CardBrand = "Visa",
                Status = "approved",
                RiskLevel = "low",
                RequiresStepUp = false,
                DeviceInfo = "Chrome 131 on Windows 11",
                Location = "Seattle, US",
                Description = "USB-C Docking Station — Amazon Marketplace",
                CallbackUrl = amazon.CallbackUrl,
                CallbackStatus = "200 OK",
                SignatureVerified = true,
                CreatedAt = t1,
                UpdatedAt = t1
            });
            AppendAuditLogLocked("12345", "pur_hist01", "Amazon", 64.50, "approve", "standard", "127.0.0.1", t1);

            string t2 = DateTime.UtcNow.AddHours(-9).ToString("o");
            Db.Purchases.Add(new PurchaseRecord
            {
                Id = "pur_hist02",
                UserId = "12345",
                SiteId = apple.Id,
                OrderId = "ord_88149",
                EventType = "large_transaction",
                Merchant = "Apple Store",
                Amount = 1499.00,
                Currency = "USD",
                CardLast4 = "9104",
                CardBrand = "Mastercard",
                Status = "rejected",
                RiskLevel = "high",
                RequiresStepUp = true,
                DeviceInfo = "Safari on Unknown iPhone",
                Location = "Lagos, NG",
                Description = "Unrecognized high-value MacBook checkout blocked",
                CallbackUrl = apple.CallbackUrl,
                CallbackStatus = "200 OK",
                SignatureVerified = true,
                CreatedAt = t2,
                UpdatedAt = t2
            });
            AppendAuditLogLocked("12345", "pur_hist02", "Apple Store", 1499.00, "reject", "biometric", "127.0.0.1", t2);

            string t3 = DateTime.UtcNow.AddHours(-3).ToString("o");
            Db.Purchases.Add(new PurchaseRecord
            {
                Id = "pur_hist03",
                UserId = "12345",
                SiteId = figma.Id,
                OrderId = "ord_88201",
                EventType = "subscription_started",
                Merchant = "Figma Pro",
                Amount = 15.00,
                Currency = "USD",
                CardLast4 = "4242",
                CardBrand = "Visa",
                Status = "approved",
                RiskLevel = "low",
                RequiresStepUp = false,
                DeviceInfo = "Chrome 131 on Windows 11",
                Location = "San Francisco, US",
                Description = "Monthly Figma Professional seat subscription",
                CallbackUrl = figma.CallbackUrl,
                CallbackStatus = "200 OK",
                SignatureVerified = true,
                CreatedAt = t3,
                UpdatedAt = t3
            });
            AppendAuditLogLocked("12345", "pur_hist03", "Figma Pro", 15.00, "approve", "standard", "127.0.0.1", t3);

            // Live pending purchase matching the prompt's exact Amazon $99.99 example!
            string t4 = DateTime.UtcNow.AddMinutes(-2).ToString("o");
            Db.Purchases.Add(new PurchaseRecord
            {
                Id = "pur_abc123",
                UserId = "12345",
                SiteId = amazon.Id,
                OrderId = "ord_99001",
                EventType = "purchase_pending",
                Merchant = "Amazon",
                Amount = 99.99,
                Currency = "USD",
                CardLast4 = "4242",
                CardBrand = "Visa",
                Status = "pending",
                RiskLevel = "low",
                RequiresStepUp = false,
                DeviceInfo = "Chrome 131 on Windows 11",
                Location = "San Francisco, US",
                Description = "Amazon purchase: $99.99 — Mechanical Keyboard & Hub",
                CallbackUrl = amazon.CallbackUrl,
                CallbackStatus = "awaiting_user_decision",
                SignatureVerified = true,
                CreatedAt = t4,
                UpdatedAt = t4
            });

            Db.MerchantOrders.Add(new MerchantOrderRecord
            {
                OrderId = "ord_99001",
                PurchaseId = "pur_abc123",
                EventType = "purchase_pending",
                Merchant = "Amazon",
                Amount = 99.99,
                Currency = "USD",
                WebsiteStatus = "awaiting_approval",
                Description = "Amazon purchase: $99.99 — Mechanical Keyboard & Hub",
                WebhookRequestJson = "{\"event\":\"purchase_pending\",\"userId\":\"12345\",\"amount\":99.99,\"merchant\":\"Amazon\"}",
                CallbackPayloadJson = "",
                SignatureValid = false,
                CreatedAt = t4,
                UpdatedAt = t4
            });

            SaveDatabaseLocked();
        }

        private static void SaveDatabaseLocked()
        {
            string tmp = DataFile + ".tmp";
            File.WriteAllText(tmp, Json.Serialize(Db), Encoding.UTF8);
            if (File.Exists(DataFile)) File.Delete(DataFile);
            File.Move(tmp, DataFile);
        }

        // ==================== UTILITIES ====================

        private static Dictionary<string, object> ParseJsonObject(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return new Dictionary<string, object>();
            try
            {
                Dictionary<string, object> obj = Json.Deserialize<Dictionary<string, object>>(text);
                return obj ?? new Dictionary<string, object>();
            }
            catch
            {
                return new Dictionary<string, object>();
            }
        }

        private static string GetStr(Dictionary<string, object> d, string key, string fallback = "")
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return fallback;
            return Convert.ToString(d[key], CultureInfo.InvariantCulture);
        }

        private static double GetDouble(Dictionary<string, object> d, string key, double fallback)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return fallback;
            double v;
            if (double.TryParse(Convert.ToString(d[key], CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out v))
            {
                return v;
            }
            return fallback;
        }

        private static Dictionary<string, object> Dict(params object[] kv)
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            for (int i = 0; i + 1 < kv.Length; i += 2)
            {
                d[Convert.ToString(kv[i])] = kv[i + 1];
            }
            return d;
        }

        private static string IsoNow()
        {
            return DateTime.UtcNow.ToString("o");
        }
    }

    // ==================== CRYPTO ENGINE ====================

    public static class CryptoUtil
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

        public static string RandomHex(int byteCount)
        {
            byte[] b = new byte[byteCount];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(b);
            }
            return ToHex(b);
        }

        public static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }

        public static string Sha256Hex(string input)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return ToHex(sha.ComputeHash(Encoding.UTF8.GetBytes(input)));
            }
        }

        public static string HmacSha256Hex(string message, string secret)
        {
            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                return ToHex(hmac.ComputeHash(Encoding.UTF8.GetBytes(message)));
            }
        }

        // Portable PBKDF2-HMAC-SHA256 (works on all .NET 4.0+ runtimes)
        public static string HashPassword(string password)
        {
            byte[] salt = new byte[16];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(salt);
            int iterations = 15000;
            byte[] dk = Pbkdf2Sha256(Encoding.UTF8.GetBytes(password), salt, iterations, 32);
            return "pbkdf2_sha256$" + iterations + "$" + Convert.ToBase64String(salt) + "$" + Convert.ToBase64String(dk);
        }

        public static bool VerifyPassword(string password, string stored)
        {
            if (string.IsNullOrEmpty(stored)) return false;
            string[] parts = stored.Split('$');
            if (parts.Length != 4 || parts[0] != "pbkdf2_sha256") return false;
            int iterations;
            if (!int.TryParse(parts[1], out iterations)) return false;
            byte[] salt = Convert.FromBase64String(parts[2]);
            byte[] expected = Convert.FromBase64String(parts[3]);
            byte[] actual = Pbkdf2Sha256(Encoding.UTF8.GetBytes(password), salt, iterations, expected.Length);
            return ConstantTimeEquals(expected, actual);
        }

        private static byte[] Pbkdf2Sha256(byte[] password, byte[] salt, int iterations, int length)
        {
            using (HMACSHA256 hmac = new HMACSHA256(password))
            {
                int hashLen = 32;
                int blocks = (int)Math.Ceiling((double)length / hashLen);
                byte[] output = new byte[blocks * hashLen];
                for (int i = 1; i <= blocks; i++)
                {
                    byte[] saltBlock = new byte[salt.Length + 4];
                    Buffer.BlockCopy(salt, 0, saltBlock, 0, salt.Length);
                    saltBlock[salt.Length] = (byte)(i >> 24);
                    saltBlock[salt.Length + 1] = (byte)(i >> 16);
                    saltBlock[salt.Length + 2] = (byte)(i >> 8);
                    saltBlock[salt.Length + 3] = (byte)i;

                    byte[] u = hmac.ComputeHash(saltBlock);
                    byte[] t = (byte[])u.Clone();
                    for (int iter = 1; iter < iterations; iter++)
                    {
                        u = hmac.ComputeHash(u);
                        for (int j = 0; j < hashLen; j++) t[j] ^= u[j];
                    }
                    Buffer.BlockCopy(t, 0, output, (i - 1) * hashLen, hashLen);
                }
                byte[] result = new byte[length];
                Buffer.BlockCopy(output, 0, result, 0, length);
                return result;
            }
        }

        // Standard HS256 JWT
        public static string CreateJwt(string userId, string email, string secret, int expiresSeconds)
        {
            long now = UnixTimeSeconds(DateTime.UtcNow);
            string headerJson = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
            string payloadJson = Json.Serialize(new Dictionary<string, object>
            {
                { "sub", userId },
                { "email", email },
                { "iat", now },
                { "exp", now + expiresSeconds }
            });
            string unsignedToken = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson)) + "." + Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                byte[] sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(unsignedToken));
                return unsignedToken + "." + Base64UrlEncode(sig);
            }
        }

        public static Dictionary<string, object> VerifyJwt(string token, string secret)
        {
            if (string.IsNullOrWhiteSpace(token)) return null;
            string[] parts = token.Split('.');
            if (parts.Length != 3) return null;

            string unsignedToken = parts[0] + "." + parts[1];
            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                string expectedSig = Base64UrlEncode(hmac.ComputeHash(Encoding.UTF8.GetBytes(unsignedToken)));
                if (!ConstantTimeEquals(expectedSig, parts[2])) return null;
            }

            try
            {
                string payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));
                Dictionary<string, object> claims = Json.Deserialize<Dictionary<string, object>>(payloadJson);
                if (claims == null || !claims.ContainsKey("exp")) return null;
                long exp = Convert.ToInt64(claims["exp"]);
                if (UnixTimeSeconds(DateTime.UtcNow) > exp) return null;
                return claims;
            }
            catch
            {
                return null;
            }
        }

        // RFC 6238 TOTP (6 digits, 30s period, HMAC-SHA1)
        private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

        public static string GenerateBase32Secret()
        {
            byte[] random = new byte[10];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) rng.GetBytes(random);
            StringBuilder sb = new StringBuilder();
            int buffer = random[0];
            int next = 1;
            int bitsLeft = 8;
            while (bitsLeft > 0 || next < random.Length)
            {
                if (bitsLeft < 5)
                {
                    if (next < random.Length)
                    {
                        buffer <<= 8;
                        buffer |= (random[next++] & 0xff);
                        bitsLeft += 8;
                    }
                    else
                    {
                        int pad = 5 - bitsLeft;
                        buffer <<= pad;
                        bitsLeft += pad;
                    }
                }
                int index = 0x1f & (buffer >> (bitsLeft - 5));
                bitsLeft -= 5;
                sb.Append(Base32Alphabet[index]);
            }
            return sb.ToString();
        }

        public static string ComputeTotp(string base32Secret, DateTime utcTime)
        {
            long timestep = UnixTimeSeconds(utcTime) / 30;
            return ComputeHotp(Base32Decode(base32Secret), timestep);
        }

        public static bool VerifyTotp(string base32Secret, string code)
        {
            if (string.IsNullOrEmpty(base32Secret) || string.IsNullOrEmpty(code)) return false;
            string clean = code.Replace(" ", "").Replace("-", "").Trim();
            if (clean.Length != 6) return false;
            byte[] key = Base32Decode(base32Secret);
            long step = UnixTimeSeconds(DateTime.UtcNow) / 30;
            for (long offset = -1; offset <= 1; offset++)
            {
                if (ConstantTimeEquals(ComputeHotp(key, step + offset), clean)) return true;
            }
            return false;
        }

        private static string ComputeHotp(byte[] key, long counter)
        {
            byte[] msg = new byte[8];
            for (int i = 7; i >= 0; i--)
            {
                msg[i] = (byte)(counter & 0xff);
                counter >>= 8;
            }
            using (HMACSHA1 hmac = new HMACSHA1(key))
            {
                byte[] hash = hmac.ComputeHash(msg);
                int offset = hash[hash.Length - 1] & 0x0f;
                int binary =
                    ((hash[offset] & 0x7f) << 24) |
                    ((hash[offset + 1] & 0xff) << 16) |
                    ((hash[offset + 2] & 0xff) << 8) |
                    (hash[offset + 3] & 0xff);
                int otp = binary % 1000000;
                return otp.ToString("D6", CultureInfo.InvariantCulture);
            }
        }

        private static byte[] Base32Decode(string input)
        {
            string clean = input.Trim().Replace("=", "").Replace(" ", "").ToUpperInvariant();
            List<byte> output = new List<byte>();
            int buffer = 0;
            int bitsLeft = 0;
            foreach (char c in clean)
            {
                int val = Base32Alphabet.IndexOf(c);
                if (val < 0) continue;
                buffer <<= 5;
                buffer |= (val & 0x1f);
                bitsLeft += 5;
                if (bitsLeft >= 8)
                {
                    output.Add((byte)((buffer >> (bitsLeft - 8)) & 0xff));
                    bitsLeft -= 8;
                }
            }
            return output.ToArray();
        }

        public static long UnixTimeSeconds(DateTime utc)
        {
            return (long)(utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        public static bool ConstantTimeEquals(string a, string b)
        {
            if (a == null || b == null) return false;
            return ConstantTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
        }

        public static bool ConstantTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        private static string Base64UrlEncode(byte[] input)
        {
            return Convert.ToBase64String(input).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        private static byte[] Base64UrlDecode(string input)
        {
            string s = input.Replace('-', '+').Replace('_', '/');
            switch (s.Length % 4)
            {
                case 2: s += "=="; break;
                case 3: s += "="; break;
            }
            return Convert.FromBase64String(s);
        }
    }

    // ==================== DATABASE MODELS ====================

    public class DatabaseModel
    {
        public List<UserRecord> Users = new List<UserRecord>();
        public List<ConnectedSiteRecord> ConnectedSites = new List<ConnectedSiteRecord>();
        public List<CardRecord> Cards = new List<CardRecord>();
        public List<PurchaseRecord> Purchases = new List<PurchaseRecord>();
        public List<ApprovalLogRecord> ApprovalLogs = new List<ApprovalLogRecord>();
        public List<MerchantOrderRecord> MerchantOrders = new List<MerchantOrderRecord>();
    }

    public class UserRecord
    {
        public string Id;
        public string Name;
        public string Email;
        public string PasswordHash;
        public string TotpSecret;
        public bool TotpEnabled;
        public bool BiometricEnabled;
        public double LargeTxThreshold;
        public string CreatedAt;
    }

    public class ConnectedSiteRecord
    {
        public string Id;
        public string UserId;
        public string SiteName;
        public string Domain;
        public string ApiKey;
        public string WebhookSecret;
        public string CallbackUrl;
        public string Status;
        public string ConnectedAt;
    }

    public class CardRecord
    {
        public string Id;
        public string UserId;
        public string Brand;
        public string Last4;
        public int ExpMonth;
        public int ExpYear;
        public string Nickname;
        public string Status;
        public string AddedVia;
        public string AddedAt;
    }

    public class PurchaseRecord
    {
        public string Id;
        public string UserId;
        public string SiteId;
        public string OrderId;
        public string EventType;
        public string Merchant;
        public double Amount;
        public string Currency;
        public string CardLast4;
        public string CardBrand;
        public string LinkedCardId;
        public string Status;
        public string RiskLevel;
        public bool RequiresStepUp;
        public string DeviceInfo;
        public string Location;
        public string Description;
        public string CallbackUrl;
        public string CallbackStatus;
        public bool SignatureVerified;
        public string CreatedAt;
        public string UpdatedAt;
    }

    public class ApprovalLogRecord
    {
        public string Id;
        public string PurchaseId;
        public string UserId;
        public string Merchant;
        public double Amount;
        public string Action;
        public string VerificationMethod;
        public string Signature;
        public string PrevHash;
        public string EntryHash;
        public string IpAddress;
        public string ApprovedAt;
    }

    public class MerchantOrderRecord
    {
        public string OrderId;
        public string PurchaseId;
        public string EventType;
        public string Merchant;
        public double Amount;
        public string Currency;
        public string WebsiteStatus;
        public string Description;
        public string WebhookRequestJson;
        public string CallbackPayloadJson;
        public bool SignatureValid;
        public string CreatedAt;
        public string UpdatedAt;
    }
}
