// MiniMFA - a tiny standalone TOTP authenticator for Windows.
// Build (no install needed, uses the .NET Framework compiler that ships with Windows):
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe /out:MiniMFA.exe /r:System.Security.dll MiniMFA.cs
// Accounts are shared by every user of this PC. They are stored in
// %ProgramData%\MiniMFA\accounts.dat, encrypted with Windows DPAPI (machine scope):
// any user of this PC can read them, but the file is useless on another PC.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace MiniMFA
{
    public class Account
    {
        public string Name;
        public string Secret;      // Base32
        public int Digits = 6;
        public int Period = 30;
        public string Algorithm = "SHA1";
    }

    public static class Totp
    {
        public static byte[] Base32Decode(string input)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            string s = input.ToUpperInvariant().Replace(" ", "").Replace("-", "").TrimEnd('=');
            if (s.Length == 0) throw new FormatException("Secret is empty.");
            List<byte> output = new List<byte>();
            int buffer = 0, bits = 0;
            foreach (char c in s)
            {
                int val = alphabet.IndexOf(c);
                if (val < 0) throw new FormatException("Secret contains an invalid character: '" + c + "'. Use Base32 (A-Z, 2-7).");
                buffer = (buffer << 5) | val;
                bits += 5;
                if (bits >= 8)
                {
                    bits -= 8;
                    output.Add((byte)((buffer >> bits) & 0xFF));
                }
            }
            return output.ToArray();
        }

        public static string Compute(Account a, DateTime utcNow)
        {
            long unix = (long)(utcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            return ComputeAt(Base32Decode(a.Secret), unix / a.Period, a.Digits, a.Algorithm);
        }

        public static string ComputeAt(byte[] key, long counter, int digits, string algorithm)
        {
            byte[] msg = BitConverter.GetBytes(counter);
            if (BitConverter.IsLittleEndian) Array.Reverse(msg);

            HMAC hmac;
            switch ((algorithm ?? "SHA1").ToUpperInvariant())
            {
                case "SHA256": hmac = new HMACSHA256(key); break;
                case "SHA512": hmac = new HMACSHA512(key); break;
                default: hmac = new HMACSHA1(key); break;
            }
            byte[] hash;
            using (hmac) { hash = hmac.ComputeHash(msg); }

            int offset = hash[hash.Length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
            long mod = 1;
            for (int i = 0; i < digits; i++) mod *= 10;
            return (binary % mod).ToString().PadLeft(digits, '0');
        }

        public static int SecondsRemaining(Account a, DateTime utcNow)
        {
            long unix = (long)(utcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            return a.Period - (int)(unix % a.Period);
        }
    }

    public static class Store
    {
        static readonly byte[] Entropy = Encoding.UTF8.GetBytes("MiniMFA-v1");

        // Not readonly so the self-test can point them at a temporary folder.
        public static string SharedDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MiniMFA");
        public static string PersonalDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MiniMFA");

        public static string FilePath { get { return Path.Combine(SharedDir, "accounts.dat"); } }

        // Accounts saved by v1.0, which kept them private to one Windows user.
        public static string PersonalPath { get { return Path.Combine(PersonalDir, "accounts.dat"); } }

        public static List<Account> Load()
        {
            if (!Directory.Exists(SharedDir)) return new List<Account>();
            using (Lock()) return Read(FilePath, DataProtectionScope.LocalMachine);
        }

        // Re-reads the file under a lock before changing it, so users who have
        // the app open at the same time do not overwrite each other.
        public static List<Account> Update(Action<List<Account>> change)
        {
            EnsureSharedDir();
            using (Lock())
            {
                List<Account> current = Read(FilePath, DataProtectionScope.LocalMachine);
                change(current);
                Write(current);
                return current;
            }
        }

        public static List<Account> LoadPersonal()
        {
            return Read(PersonalPath, DataProtectionScope.CurrentUser);
        }

        public static List<Account> ImportPersonal(List<Account> personal)
        {
            List<Account> merged = Update(delegate(List<Account> current)
            {
                foreach (Account a in personal)
                    if (!current.Exists(delegate(Account b) { return Same(a, b); })) current.Add(a);
            });
            // Keep the old file as a backup, under a name that is not imported again.
            File.Move(PersonalPath, Path.Combine(PersonalDir, "accounts.imported-" + DateTime.Now.ToString("yyyyMMddHHmmss") + ".dat"));
            return merged;
        }

        public static bool Same(Account a, Account b)
        {
            return a.Name == b.Name && a.Secret == b.Secret;
        }

        static void EnsureSharedDir()
        {
            if (Directory.Exists(SharedDir)) return;
            Directory.CreateDirectory(SharedDir);
            // By default other users could read but not change files created here.
            DirectorySecurity acl = Directory.GetAccessControl(SharedDir);
            acl.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(SharedDir, acl);
        }

        static FileStream Lock()
        {
            for (int attempt = 0; ; attempt++)
            {
                try { return new FileStream(Path.Combine(SharedDir, "accounts.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
                catch (IOException) { if (attempt >= 30) throw; Thread.Sleep(100); }
            }
        }

        static List<Account> Read(string path, DataProtectionScope scope)
        {
            List<Account> list = new List<Account>();
            if (!File.Exists(path)) return list;
            byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, scope);
            string text = Encoding.UTF8.GetString(plain);
            foreach (string line in text.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string[] p = line.Split('|');
                if (p.Length < 5) continue;
                Account a = new Account();
                a.Name = Uri.UnescapeDataString(p[0]);
                a.Secret = Uri.UnescapeDataString(p[1]);
                a.Digits = int.Parse(p[2]);
                a.Period = int.Parse(p[3]);
                a.Algorithm = p[4];
                list.Add(a);
            }
            return list;
        }

        static void Write(List<Account> list)
        {
            StringBuilder sb = new StringBuilder();
            foreach (Account a in list)
            {
                sb.Append(Uri.EscapeDataString(a.Name)).Append('|')
                  .Append(Uri.EscapeDataString(a.Secret)).Append('|')
                  .Append(a.Digits).Append('|')
                  .Append(a.Period).Append('|')
                  .Append(a.Algorithm).Append('\n');
            }
            byte[] enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(sb.ToString()), Entropy, DataProtectionScope.LocalMachine);
            string tmp = FilePath + ".tmp";
            File.WriteAllBytes(tmp, enc);
            if (File.Exists(FilePath)) File.Replace(tmp, FilePath, null, true);
            else File.Move(tmp, FilePath);
        }
    }

    public class AddForm : Form
    {
        TextBox txtName = new TextBox();
        TextBox txtSecret = new TextBox();
        ComboBox cboDigits = new ComboBox();
        ComboBox cboPeriod = new ComboBox();
        ComboBox cboAlgo = new ComboBox();
        public Account Result;

        public AddForm()
        {
            Text = "Add account";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(420, 230);
            Font = new Font("Segoe UI", 9F);

            int y = 15;
            AddRow("Account name:", txtName, ref y);
            AddRow("Secret key:", txtSecret, ref y);
            Label hint = new Label();
            hint.Text = "Base32 key (e.g. JBSW Y3DP ...) or a full otpauth:// URI";
            hint.ForeColor = Color.Gray;
            hint.SetBounds(120, y - 6, 290, 18);
            Controls.Add(hint);
            y += 16;

            cboDigits.Items.AddRange(new object[] { "6", "7", "8" }); cboDigits.SelectedIndex = 0;
            cboPeriod.Items.AddRange(new object[] { "30", "60" }); cboPeriod.SelectedIndex = 0;
            cboAlgo.Items.AddRange(new object[] { "SHA1", "SHA256", "SHA512" }); cboAlgo.SelectedIndex = 0;
            foreach (ComboBox c in new[] { cboDigits, cboPeriod, cboAlgo }) c.DropDownStyle = ComboBoxStyle.DropDownList;

            Label adv = new Label(); adv.Text = "Advanced (leave defaults unless told otherwise):"; adv.ForeColor = Color.Gray;
            adv.SetBounds(15, y, 390, 18); Controls.Add(adv); y += 22;
            AddSmall("Digits", cboDigits, 15, y);
            AddSmall("Period (s)", cboPeriod, 150, y);
            AddSmall("Algorithm", cboAlgo, 285, y);
            y += 50;

            Button ok = new Button(); ok.Text = "Add"; ok.SetBounds(230, y, 85, 28);
            Button cancel = new Button(); cancel.Text = "Cancel"; cancel.SetBounds(320, y, 85, 28);
            cancel.DialogResult = DialogResult.Cancel;
            ok.Click += OnOk;
            Controls.Add(ok); Controls.Add(cancel);
            AcceptButton = ok; CancelButton = cancel;
        }

        void AddRow(string label, Control c, ref int y)
        {
            Label l = new Label(); l.Text = label; l.SetBounds(15, y + 3, 105, 20);
            c.SetBounds(120, y, 285, 24);
            Controls.Add(l); Controls.Add(c);
            y += 32;
        }

        void AddSmall(string label, Control c, int x, int y)
        {
            Label l = new Label(); l.Text = label; l.SetBounds(x, y, 120, 18);
            c.SetBounds(x, y + 18, 120, 24);
            Controls.Add(l); Controls.Add(c);
        }

        void OnOk(object sender, EventArgs e)
        {
            Account a = new Account();
            a.Name = txtName.Text.Trim();
            a.Digits = int.Parse((string)cboDigits.SelectedItem);
            a.Period = int.Parse((string)cboPeriod.SelectedItem);
            a.Algorithm = (string)cboAlgo.SelectedItem;
            string secret = txtSecret.Text.Trim();

            try
            {
                if (secret.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
                    ParseUri(secret, a);
                else
                    a.Secret = secret;

                a.Secret = a.Secret.ToUpperInvariant().Replace(" ", "").Replace("-", "");
                Totp.Base32Decode(a.Secret); // validate
                if (a.Name.Length == 0) throw new FormatException("Please enter an account name.");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Invalid input", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            Result = a;
            DialogResult = DialogResult.OK;
            Close();
        }

        static void ParseUri(string uriText, Account a)
        {
            Uri uri = new Uri(uriText);
            if (!uri.Host.Equals("totp", StringComparison.OrdinalIgnoreCase))
                throw new FormatException("Only otpauth://totp/ URIs are supported.");
            string label = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/'));
            string issuer = null;
            foreach (string pair in uri.Query.TrimStart('?').Split('&'))
            {
                int i = pair.IndexOf('=');
                if (i < 0) continue;
                string k = pair.Substring(0, i).ToLowerInvariant();
                string v = Uri.UnescapeDataString(pair.Substring(i + 1).Replace('+', ' '));
                if (k == "secret") a.Secret = v;
                else if (k == "digits") a.Digits = int.Parse(v);
                else if (k == "period") a.Period = int.Parse(v);
                else if (k == "algorithm") a.Algorithm = v.ToUpperInvariant();
                else if (k == "issuer") issuer = v;
            }
            if (string.IsNullOrEmpty(a.Secret)) throw new FormatException("The URI has no secret= parameter.");
            if (a.Name.Length == 0)
            {
                if (issuer != null && !label.StartsWith(issuer + ":")) a.Name = issuer + " (" + label + ")";
                else a.Name = label;
            }
        }
    }

    public class MainForm : Form
    {
        List<Account> accounts;
        ListView list = new ListView();
        System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        DateTime loadedStamp;
        Label status = new Label();

        public MainForm()
        {
            Text = "SalusCare MiniMFA";
            ClientSize = new Size(440, 360);
            MinimumSize = new Size(380, 250);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9F);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            list.View = View.Details;
            list.FullRowSelect = true;
            list.MultiSelect = false;
            list.HideSelection = false;
            list.Font = new Font("Segoe UI", 11F);
            list.Columns.Add("Account", 220);
            list.Columns.Add("Code", 120);
            list.Columns.Add("Expires", 70);
            list.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            list.SetBounds(10, 10, 420, 270);
            list.DoubleClick += delegate { CopySelected(); };
            list.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.Control && e.KeyCode == Keys.C) CopySelected();
                if (e.KeyCode == Keys.Delete) RemoveSelected();
            };
            Controls.Add(list);

            Button add = MakeButton("Add...", 10);
            Button copy = MakeButton("Copy code", 105);
            Button remove = MakeButton("Remove", 200);
            add.Click += delegate { AddAccount(); };
            copy.Click += delegate { CopySelected(); };
            remove.Click += delegate { RemoveSelected(); };

            status.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            status.SetBounds(10, 330, 420, 20);
            status.ForeColor = Color.Gray;
            status.Text = "Double-click an account to copy its code.";
            Controls.Add(status);

            try { accounts = Store.Load(); loadedStamp = Stamp(); }
            catch (Exception ex)
            {
                MessageBox.Show("Could not read saved accounts:\n" + ex.Message, "MiniMFA", MessageBoxButtons.OK, MessageBoxIcon.Error);
                accounts = new List<Account>();
            }

            OfferImport();
            RebuildList();
            timer.Interval = 500;
            timer.Tick += delegate { ReloadIfChanged(); RefreshCodes(); };
            timer.Start();
        }

        static DateTime Stamp()
        {
            return File.GetLastWriteTimeUtc(Store.FilePath);
        }

        // Pick up accounts that another user added or removed.
        void ReloadIfChanged()
        {
            try
            {
                if (!File.Exists(Store.FilePath)) return;
                DateTime stamp = Stamp();
                if (stamp == loadedStamp) return;
                accounts = Store.Load();
                loadedStamp = stamp;
                RebuildList();
            }
            catch { } // busy or unreadable right now: retried on the next tick
        }

        void OfferImport()
        {
            try
            {
                if (!File.Exists(Store.PersonalPath)) return;
                List<Account> personal = Store.LoadPersonal();
                if (personal.Count == 0) return;
                if (MessageBox.Show("You have " + personal.Count + " account(s) saved only for your Windows user.\n\n" +
                    "Share them with ALL users of this PC? Anyone who signs in to this PC will be able to see and copy these codes.\n\n" +
                    "If you choose No, they stay private and are not shown here. You will be asked again next time.",
                    "SalusCare MiniMFA", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
                accounts = Store.ImportPersonal(personal);
                loadedStamp = Stamp();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not import your existing accounts:\n" + ex.Message, "SalusCare MiniMFA", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        Button MakeButton(string text, int x)
        {
            Button b = new Button();
            b.Text = text;
            b.SetBounds(x, 292, 90, 30);
            b.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            Controls.Add(b);
            return b;
        }

        void RebuildList()
        {
            list.BeginUpdate();
            list.Items.Clear();
            foreach (Account a in accounts)
            {
                ListViewItem item = new ListViewItem(new[] { a.Name, "", "" });
                item.Tag = a;
                list.Items.Add(item);
            }
            list.EndUpdate();
            RefreshCodes();
        }

        void RefreshCodes()
        {
            DateTime now = DateTime.UtcNow;
            foreach (ListViewItem item in list.Items)
            {
                Account a = (Account)item.Tag;
                string code;
                try { code = Totp.Compute(a, now); } catch { code = "error"; }
                if (code.Length == 6) code = code.Substring(0, 3) + " " + code.Substring(3);
                else if (code.Length == 8) code = code.Substring(0, 4) + " " + code.Substring(4);
                int left = Totp.SecondsRemaining(a, now);
                if (item.SubItems[1].Text != code) item.SubItems[1].Text = code;
                string l = left + "s";
                if (item.SubItems[2].Text != l) item.SubItems[2].Text = l;
                item.ForeColor = left <= 5 ? Color.Firebrick : SystemColors.WindowText;
            }
        }

        void AddAccount()
        {
            using (AddForm f = new AddForm())
            {
                if (f.ShowDialog(this) != DialogResult.OK) return;
                Account added = f.Result;
                Change(delegate(List<Account> current) { current.Add(added); });
            }
        }

        void CopySelected()
        {
            if (list.SelectedItems.Count == 0) { status.Text = "Select an account first."; return; }
            Account a = (Account)list.SelectedItems[0].Tag;
            string code = Totp.Compute(a, DateTime.UtcNow);
            Clipboard.SetText(code);
            status.Text = "Copied code for " + a.Name + ".";
        }

        void RemoveSelected()
        {
            if (list.SelectedItems.Count == 0) return;
            Account a = (Account)list.SelectedItems[0].Tag;
            if (MessageBox.Show(this, "Remove \"" + a.Name + "\" for ALL users of this PC?\n\nMake sure you have another way to sign in to this account.",
                "Remove account", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            Change(delegate(List<Account> current) { current.RemoveAll(delegate(Account b) { return Store.Same(a, b); }); });
        }

        void Change(Action<List<Account>> change)
        {
            try { accounts = Store.Update(change); loadedStamp = Stamp(); RebuildList(); }
            catch (Exception ex) { MessageBox.Show(this, "Could not save:\n" + ex.Message, "MiniMFA", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        }
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "--selftest") return SelfTest();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            return 0;
        }

        // RFC 6238 Appendix B test vectors (SHA1, 8 digits).
        static int SelfTest()
        {
            byte[] key = Encoding.ASCII.GetBytes("12345678901234567890");
            long[] times = { 59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000 };
            string[] expected = { "94287082", "07081804", "14050471", "89005924", "69279037", "65353130" };
            int fails = 0;
            for (int i = 0; i < times.Length; i++)
            {
                string got = Totp.ComputeAt(key, times[i] / 30, 8, "SHA1");
                if (got != expected[i]) fails++;
                Console.WriteLine(times[i] + ": " + got + (got == expected[i] ? " OK" : " FAIL (expected " + expected[i] + ")"));
            }
            fails += StoreTest();
            return fails;
        }

        // Exercises shared storage in a temporary folder; never touches real accounts.
        static int StoreTest()
        {
            string root = Path.Combine(Path.GetTempPath(), "MiniMFA-test-" + Guid.NewGuid().ToString("N"));
            Store.SharedDir = Path.Combine(root, "shared");
            Store.PersonalDir = Path.Combine(root, "personal");
            int fails = 0;
            try
            {
                Account a = new Account(); a.Name = "A|1"; a.Secret = "JBSWY3DPEHPK3PXP";
                Account b = new Account(); b.Name = "B"; b.Secret = "JBSWY3DPEHPK3PXP"; b.Digits = 8;
                fails += Check("empty at first", Store.Load().Count == 0);
                Store.Update(delegate(List<Account> l) { l.Add(a); });

                Directory.CreateDirectory(Store.PersonalDir);
                string line = "B|JBSWY3DPEHPK3PXP|8|30|SHA1\nA%7C1|JBSWY3DPEHPK3PXP|6|30|SHA1\n";
                File.WriteAllBytes(Store.PersonalPath, ProtectedData.Protect(Encoding.UTF8.GetBytes(line), Encoding.UTF8.GetBytes("MiniMFA-v1"), DataProtectionScope.CurrentUser));
                Store.ImportPersonal(Store.LoadPersonal());
                List<Account> got = Store.Load();
                fails += Check("v1.0 import without duplicates", got.Count == 2 && Store.Same(got[0], a) && Store.Same(got[1], b) && got[1].Digits == 8);
                fails += Check("old file kept as backup", !File.Exists(Store.PersonalPath) && Directory.GetFiles(Store.PersonalDir).Length == 1);

                bool usersCanModify = false;
                SecurityIdentifier users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                foreach (FileSystemAccessRule r in File.GetAccessControl(Store.FilePath).GetAccessRules(true, true, typeof(SecurityIdentifier)))
                    if (r.IdentityReference.Equals(users) && r.AccessControlType == AccessControlType.Allow && (r.FileSystemRights & FileSystemRights.Modify) == FileSystemRights.Modify) usersCanModify = true;
                fails += Check("all users can read and change the file", usersCanModify);

                Thread[] threads = new Thread[4];
                for (int t = 0; t < threads.Length; t++)
                {
                    int id = t;
                    threads[t] = new Thread(delegate()
                    {
                        for (int i = 0; i < 5; i++)
                        {
                            Account n = new Account(); n.Name = id + "-" + i; n.Secret = "JBSWY3DPEHPK3PXP";
                            Store.Update(delegate(List<Account> l) { l.Add(n); });
                        }
                    });
                    threads[t].Start();
                }
                foreach (Thread t in threads) t.Join();
                fails += Check("simultaneous changes all kept", Store.Load().Count == 22);
            }
            finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
            return fails;
        }

        static int Check(string name, bool ok)
        {
            Console.WriteLine(name + (ok ? ": OK" : ": FAIL"));
            return ok ? 0 : 1;
        }

    }
}
