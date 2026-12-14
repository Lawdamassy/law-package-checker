// PackageScanCore.cs
// unitypackage / zip / フォルダを、Unity に入れる前に検査する。中のコードは一切実行しない。
//
// 使い道は2つある。
//   1. scan-package.ps1 が Add-Type で読み込み、Unity を開かずに検査する。
//   2. Unity のエディタ拡張（LawHierarchy のインストール機能）にこのファイルをそのまま入れる。
// どちらも、検査の前に PackageScanner.RulesFile に PackageScanRules.txt の場所を入れる。
// そのため C# 5 の文法だけで書く（Windows PowerShell 5.1 の Add-Type が C# 5 までのため）。
// UnityEngine / UnityEditor には依存しない。
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Lawdamassy.PackageScan
{
    public enum Severity { Info = 0, Caution = 1, Warning = 2, Danger = 3 }

    public sealed class Finding
    {
        public Severity Severity;
        public string RuleId;
        public string Path;
        public int Line;        // 0 は行番号なし
        public string Message;
        public string Excerpt;  // 該当行（無ければ null）
    }

    public sealed class ScanReport
    {
        public string Source;
        public string Error;
        public List<Finding> Findings = new List<Finding>();
        public List<string> Hosts = new List<string>();
        public int FileCount;
        public int ScriptCount;
        public int AutoRunScriptCount;
        public int DllCount;
        public int ExecutableCount;

        internal Dictionary<string, List<string>> TagFiles = new Dictionary<string, List<string>>();
        internal HashSet<string> HostSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public bool HasCode { get { return ScriptCount + DllCount + ExecutableCount > 0; } }

        public Severity Verdict
        {
            get
            {
                Severity max = Severity.Info;
                foreach (Finding f in Findings) if (f.Severity > max) max = f.Severity;
                return max;
            }
        }

        internal Finding Add(Severity sev, string ruleId, string path, int line, string message, string excerpt)
        {
            Finding f = new Finding();
            f.Severity = sev; f.RuleId = ruleId; f.Path = path; f.Line = line; f.Message = message; f.Excerpt = excerpt;
            Findings.Add(f);
            return f;
        }

        internal void Tag(string tag, string path)
        {
            List<string> list;
            if (!TagFiles.TryGetValue(tag, out list)) { list = new List<string>(); TagFiles[tag] = list; }
            if (!list.Contains(path)) list.Add(path);
        }
    }

    public static class PackageScanner
    {
        // ---- 上限（巨大なファイルや細工されたファイルで止まらないため） ----
        const long MaxScriptBytes = 16L * 1024 * 1024;
        const long MaxDllBytes = 128L * 1024 * 1024;
        const long MaxNestedArchiveBytes = 300L * 1024 * 1024;
        const int MaxDepth = 4;
        const int MaxPerRule = 4;
        const int HeadBytes = 4096;

        static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(3);

        sealed class Rule
        {
            public string Id;
            public string Tag;
            public Severity Severity;
            public Regex Regex;
            public string Message;
            public string[] Hints;
        }

        // =====================================================================
        // 検査の決まり
        // =====================================================================
        // 決まり（危険な形を表す正規表現や、名前の一覧）は、このファイルには書かず、
        // となりの PackageScanRules.txt に置く。ここに書くと、この検査コード自身が
        // 「危険な言葉が並んだスクリプト」として検査に引っかかるため。
        // データのファイルは実行されないので、スクリプトとしては検査されない。

        /// <summary>決まりのファイル（PackageScanRules.txt）の場所。検査の前に入れておく。</summary>
        public static string RulesFile;

        // スクリプト（.cs）に当てる決まり。コメントは取り除かずに調べる
        // （コメント除去を逆手に取ってコードを隠されないようにするため）。
        // Hints: この中のどれか（小文字）が本文に無ければ、その決まりは調べない（高速化のため）。
        // 正規表現が当たる文字列には必ず Hints のどれかが含まれるようにしておくこと。null なら必ず調べる。
        static Rule[] Rules;

        // 単独では何も言わない目印。組み合わせの判定だけに使う。
        // 多くのファイルに当たる言葉なので、必要になったときだけ調べる（FindMarks を参照）。
        static Rule[] Marks;

        static string _rulesFrom;
        static DateTime _rulesStamp;
        static string _rulesError;

        // 検査コードが名前で参照している印。決まりのファイルに無ければ、読み込みを失敗にする
        // （一部が欠けた決まりで「問題なし」と出さないため）。
        static readonly string[] NeededRuleTags = { "DRIVES", "DELETE", "RECURSE", "DESTROY", "PROCESS", "SHELL", "DYNLOAD", "REFLECT", "B64", "NET", "OUTSIDE", "AUTORUN", "ENUM", "CRYPTO", "RAWDISK", "DRIVER", "BOOT", "ELEVATE" };
        static readonly string[] NeededMarkTags = { "LETTERS", "ROOTJOIN", "HOME", "ENUMDIRS", "RDEL", "DYNTYPE", "DYNMEMBER", "INVOKE", "DECODE", "DELSTR", "REFLMETHOD", "RAWWRITE" };
        const int MinRules = 20;
        const int MinBinGroups = 8;

        /// <summary>
        /// 決まりを読み込む（読み込み済みで、ファイルが変わっていなければ何もしない）。
        /// 成功なら null、失敗なら理由を返す。失敗したときは検査をせず、その理由を検査結果の Error に入れる。
        /// </summary>
        public static string EnsureRules()
        {
            string file = RulesFile;
            if (string.IsNullOrEmpty(file)) return "検査の決まりのファイル（PackageScanRules.txt）の場所が指定されていません";
            try
            {
                if (!File.Exists(file))
                {
                    Rules = null;
                    _rulesFrom = null;
                    return "検査の決まりのファイルが見つかりません: " + file;
                }
                DateTime stamp = File.GetLastWriteTimeUtc(file);
                if (_rulesFrom == file && _rulesStamp == stamp && (Rules != null || _rulesError != null)) return _rulesError;
                string error = LoadRules(File.ReadAllText(file, Encoding.UTF8));
                _rulesFrom = file;
                _rulesStamp = stamp;
                _rulesError = error;
                return error;
            }
            catch (Exception e)
            {
                Rules = null;
                _rulesFrom = null;
                return "検査の決まりを読み込めませんでした: " + e.Message;
            }
        }

        /// <summary>決まりのファイルの中身（文章）から決まりを作る。成功なら null、失敗なら理由を返す。</summary>
        public static string LoadRules(string text)
        {
            Rules = null;
            Marks = null;
            BinGroups = null;
            _binExact = null;

            List<Rule> rules = new List<Rule>();
            List<Rule> marks = new List<Rule>();
            List<BinGroup> bins = new List<BinGroup>();
            string format = null;
            string kind = null;
            string name = null;
            Dictionary<string, string> one = null;
            List<string> many = null;
            int lineNo = 0;
            try
            {
                string[] lines = (text ?? "").Split('\n');
                for (int i = 0; i <= lines.Length; i++)
                {
                    lineNo = i + 1;
                    string line = i < lines.Length ? lines[i].Trim().TrimStart((char)0xFEFF) : "[end]";
                    if (line.Length == 0 || line[0] == '#') continue;
                    if (line[0] == '[')
                    {
                        if (kind != null) AddParsed(kind, name, one, many, rules, marks, bins);
                        int end = line.LastIndexOf(']');
                        if (end < 0) throw new FormatException("見出しが ] で終わっていません");
                        int sp = line.IndexOf(' ');
                        bool named = sp > 0 && sp < end;
                        kind = named ? line.Substring(1, sp - 1) : line.Substring(1, end - 1);
                        name = named ? line.Substring(sp + 1, end - sp - 1).Trim() : "";
                        one = new Dictionary<string, string>(StringComparer.Ordinal);
                        many = new List<string>();
                        continue;
                    }
                    int eq = line.IndexOf('=');
                    if (eq <= 0) throw new FormatException("「名前 = 値」の形ではありません");
                    string key = line.Substring(0, eq).Trim();
                    string value = line.Substring(eq + 1).Trim();
                    if (kind == null)
                    {
                        if (key == "format") format = value;
                        continue;
                    }
                    if (key == "hint" || key == "item") many.Add(value);
                    else one[key] = value;
                }
                lineNo = 0;

                if (format != "1") throw new FormatException("形式の番号（format = 1）がありません");
                if (rules.Count < MinRules || bins.Count < MinBinGroups) throw new FormatException("決まりの数が足りません（途中で切れているか、書き換えられています）");
                foreach (string tag in NeededRuleTags)
                    if (!HasTag(rules, tag)) throw new FormatException("必要な決まりがありません: " + tag);
                foreach (string tag in NeededMarkTags)
                    if (!HasTag(marks, tag)) throw new FormatException("必要な目印がありません: " + tag);
            }
            catch (Exception e)
            {
                return "検査の決まり（PackageScanRules.txt）を読み込めませんでした" + (lineNo > 0 ? "（" + lineNo + " 行目）" : "") + ": " + e.Message;
            }

            Rules = rules.ToArray();
            Marks = marks.ToArray();
            BinGroups = bins.ToArray();
            return null;
        }

        static bool HasTag(List<Rule> list, string tag)
        {
            foreach (Rule r in list) if (r.Tag == tag) return true;
            return false;
        }

        static string Need(Dictionary<string, string> one, string key, string kind, string name)
        {
            string v;
            if (!one.TryGetValue(key, out v) || v.Length == 0) throw new FormatException("[" + kind + " " + name + "] に " + key + " がありません");
            return v;
        }

        static Severity ParseSeverity(string s)
        {
            if (s == "Info") return Severity.Info;
            if (s == "Caution") return Severity.Caution;
            if (s == "Warning") return Severity.Warning;
            if (s == "Danger") return Severity.Danger;
            throw new FormatException("severity は Info / Caution / Warning / Danger のどれかにしてください: " + s);
        }

        static void AddParsed(string kind, string name, Dictionary<string, string> one, List<string> many, List<Rule> rules, List<Rule> marks, List<BinGroup> bins)
        {
            if (kind == "rule" || kind == "mark")
            {
                Rule r = new Rule();
                r.Id = name;
                r.Tag = Need(one, "tag", kind, name);
                r.Severity = kind == "rule" ? ParseSeverity(Need(one, "severity", kind, name)) : Severity.Info;
                r.Hints = many.Count > 0 ? many.ToArray() : null;
                RegexOptions o = RegexOptions.CultureInvariant;
                string ic;
                if (one.TryGetValue("ignorecase", out ic) && ic == "true") o |= RegexOptions.IgnoreCase;
                r.Regex = new Regex(Need(one, "pattern", kind, name), o, RegexTimeout);
                if (kind == "rule")
                {
                    r.Message = Need(one, "message", kind, name);
                    rules.Add(r);
                }
                else
                {
                    if (r.Hints == null) throw new FormatException("[mark " + name + "] に hint がありません");
                    marks.Add(r);
                }
            }
            else if (kind == "binary")
            {
                if (many.Count == 0) throw new FormatException("[binary " + name + "] に item がありません");
                BinGroup g = new BinGroup();
                g.Tag = name;
                g.Severity = ParseSeverity(Need(one, "severity", kind, name));
                g.What = Need(one, "what", kind, name);
                g.Exact = Need(one, "exact", kind, name) == "true";
                g.Items = many.ToArray();
                bins.Add(g);
            }
            else
            {
                throw new FormatException("知らない種類の見出しです: [" + kind + "]");
            }
        }


        // 文字や数字を並べて言葉を組み立てる書き方を見つけるためのもの（ExpandBuilt で使う）
        static readonly Regex CharSeq = new Regex(@"'(?:\\.|[^'\\\r\n])'(?:\s*,\s*'(?:\\.|[^'\\\r\n])'){3,}", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex CharLit = new Regex(@"'(\\.|[^'\\\r\n])'", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex NumSeq = new Regex(@"\{\s*((?:0[xX][0-9A-Fa-f]{1,2}|\d{1,3})(?:\s*,\s*(?:0[xX][0-9A-Fa-f]{1,2}|\d{1,3})){3,})\s*,?\s*\}", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex NumLit = new Regex(@"0[xX][0-9A-Fa-f]{1,2}|\d{1,3}", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex JoinCall = new Regex(@"\b[Ss]tring\s*\.\s*(Concat|Join)\s*\(\s*(?:new\s*(?:string\s*)?\[\s*\]\s*\{\s*)?((?:@?""[^""\n]*""\s*,\s*(?:new\s*(?:string\s*)?\[\s*\]\s*\{\s*)?)+@?""[^""\n]*"")", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex StrLit = new Regex(@"""([^""\n]*)""", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex ReverseLit = new Regex(@"""([^""\\\n]{3,80})""\s*\.\s*(?:ToCharArray\s*\(\s*\)\s*\.\s*)?Reverse\s*\(", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex B64Lit = new Regex(@"\bFromBase64String\s*\(\s*@?""([A-Za-z0-9+/]{8,400}={0,2})""", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex Sensitive = new Regex(@"system\.|unityeditor\.|directory|\bfile|delete|remove|process|drive|\bcmd\b|powershell|assembly|\.exe|\.dll|https?:|registry|kernel32|shell32|invoke", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, RegexTimeout);

        static readonly Regex UEscape = new Regex(@"(?<!\\)((?:\\\\)*)\\u([0-9A-Fa-f]{4})", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex XEscape = new Regex(@"(?<!\\)((?:\\\\)*)\\x([0-9A-Fa-f]{2,4})", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex Concat = new Regex(@"""\s*\+\s*[@$]{0,2}""", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex UrlHost = new Regex(@"https?://([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)", RegexOptions.CultureInvariant, RegexTimeout);
        static readonly Regex DoubleExt = new Regex(@"\.(?:png|jpe?g|gif|bmp|txt|pdf|docx?|xlsx?|mp4|mov|wav|mp3|fbx|psd|clip|zip|unitypackage)\s*\.(?:exe|scr|bat|cmd|com|pif|lnk|vbs|vbe|js|jse|ps1|hta|msi)$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, RegexTimeout);

        static readonly string[] DangerExts = { ".scr", ".pif", ".lnk", ".hta", ".vbe", ".jse", ".wsf", ".wsh", ".cpl" };
        static readonly string[] ExecExts = { ".exe", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".js", ".msi", ".msp", ".jar", ".reg", ".sh", ".apk" };
        static readonly string[] OtherArchiveExts = { ".rar", ".7z", ".tar", ".gz", ".tgz", ".lzh", ".cab", ".iso", ".xz", ".bz2" };

        // =====================================================================
        // 入口
        // =====================================================================

        /// <summary>ファイル（.unitypackage / .zip / 単体ファイル）またはフォルダを検査する。</summary>
        public static ScanReport Scan(string path)
        {
            ScanReport r = new ScanReport();
            r.Source = path;
            string bad = EnsureRules();
            if (bad != null) { r.Error = bad; return r; }
            try
            {
                if (Directory.Exists(path))
                {
                    ScanDirectory(r, path, path);
                }
                else if (File.Exists(path))
                {
                    string full = path;
                    long size = new FileInfo(full).Length;
                    ScanItem(r, "", Path.GetFileName(full), size, delegate { return File.OpenRead(full); }, 0, true);
                }
                else
                {
                    r.Error = "見つかりません: " + path;
                }
            }
            catch (Exception e)
            {
                r.Error = e.GetType().Name + ": " + e.Message;
            }
            Finish(r);
            return r;
        }

        /// <summary>
        /// すでに展開されているパッケージを検査する（Unity のインポート画面が開いたあと用）。
        /// items の Key は Unity 上の行き先（Assets/...）、Value は中身のファイルの場所（フォルダのときは null）。
        /// </summary>
        public static ScanReport ScanFiles(string label, IList<KeyValuePair<string, string>> items)
        {
            ScanReport r = new ScanReport();
            r.Source = label;
            string bad = EnsureRules();
            if (bad != null) { r.Error = bad; return r; }
            try
            {
                foreach (KeyValuePair<string, string> kv in items)
                {
                    string p = (kv.Key ?? "").Replace('\\', '/');
                    string full = kv.Value;
                    try
                    {
                        CheckName(r, p, p, true, false);
                        if (string.IsNullOrEmpty(full) || !File.Exists(full)) continue;
                        long size = new FileInfo(full).Length;
                        ScanItem(r, p, p, size, delegate { return File.OpenRead(full); }, 2, true);
                    }
                    catch (Exception e)
                    {
                        r.Add(Severity.Caution, "unreadable", p, 0, "読めませんでした（" + e.Message + "）", null);
                    }
                }
            }
            catch (Exception e)
            {
                r.Error = e.GetType().Name + ": " + e.Message;
            }
            Finish(r);
            return r;
        }

        static void ScanDirectory(ScanReport r, string root, string dir)
        {
            string[] files;
            string[] dirs;
            try
            {
                files = Directory.GetFiles(dir);
                dirs = Directory.GetDirectories(dir);
            }
            catch (Exception e)
            {
                r.Add(Severity.Caution, "unreadable", Rel(root, dir), 0, "このフォルダは読めませんでした（" + e.Message + "）", null);
                return;
            }
            foreach (string f in files)
            {
                string full = f;
                string rel = Rel(root, full);
                try
                {
                    CheckName(r, rel, rel, false, false);
                    long size = new FileInfo(full).Length;
                    ScanItem(r, rel, Path.GetFileName(full), size, delegate { return File.OpenRead(full); }, 1, true);
                }
                catch (Exception e)
                {
                    r.Add(Severity.Caution, "unreadable", rel, 0, "読めませんでした（" + e.Message + "）", null);
                }
            }
            foreach (string d in dirs)
            {
                try
                {
                    // リンク（ジャンクションなど）は辿らない。ぐるぐる回るのを防ぐ。
                    if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue;
                }
                catch (Exception) { continue; }
                ScanDirectory(r, root, d);
            }
        }

        static string Rel(string root, string full)
        {
            string a = root.TrimEnd('\\', '/');
            string s = full;
            if (s.Length > a.Length && s.StartsWith(a, StringComparison.OrdinalIgnoreCase)) s = s.Substring(a.Length + 1);
            return s.Replace('\\', '/');
        }

        // =====================================================================
        // 1つの項目（入れ物か、ただのファイルか）を振り分ける
        // =====================================================================

        static void ScanItem(ScanReport r, string display, string name, long size, Func<Stream> open, int depth, bool seekable)
        {
            string ext = NormExt(name);
            string shown = display.Length == 0 ? name : display;

            if (ext == ".unitypackage" || ext == ".zip")
            {
                if (depth > MaxDepth)
                {
                    r.Add(Severity.Caution, "too-deep", shown, 0, "入れ子が深すぎるので、この中は検査していません", null);
                    return;
                }
                try
                {
                    if (ext == ".unitypackage")
                    {
                        ScanUnityPackage(r, display, open);
                    }
                    else if (seekable)
                    {
                        ScanZip(r, display, open, depth);
                    }
                    else
                    {
                        if (size > MaxNestedArchiveBytes)
                        {
                            r.Add(Severity.Caution, "nested-too-big", shown, 0, "入れ子の zip が大きすぎます。展開してからフォルダごと検査してください", null);
                            return;
                        }
                        byte[] data;
                        bool truncated;
                        using (Stream s = open()) data = ReadUpTo(s, MaxNestedArchiveBytes, out truncated);
                        if (truncated)
                        {
                            r.Add(Severity.Caution, "nested-too-big", shown, 0, "入れ子の zip が大きすぎます。展開してからフォルダごと検査してください", null);
                            return;
                        }
                        ScanZip(r, display, delegate { return new MemoryStream(data, false); }, depth);
                    }
                }
                catch (Exception e)
                {
                    r.Add(Severity.Warning, "broken-archive", shown, 0, "開けませんでした。壊れているか、拡張子と中身が違います（" + e.Message + "）", null);
                }
                return;
            }

            if (Array.IndexOf(OtherArchiveExts, ext) >= 0)
            {
                r.FileCount++;
                r.Add(Severity.Caution, "unsupported-archive", shown, 0, "この圧縮形式は開けません。展開してからフォルダごと検査してください", null);
                return;
            }

            using (Stream s = open())
            {
                ScanLeaf(r, shown, name, size, s);
            }
        }

        // =====================================================================
        // zip
        // =====================================================================

        static void ScanZip(ScanReport r, string display, Func<Stream> open, int depth)
        {
            Encoding enc = null;
            try { enc = Encoding.GetEncoding(932); } catch (Exception) { enc = null; }  // BOOTH の zip は Shift-JIS の名前が多い

            using (Stream s = open())
            using (ZipArchive zip = enc != null ? new ZipArchive(s, ZipArchiveMode.Read, false, enc) : new ZipArchive(s, ZipArchiveMode.Read, false))
            {
                foreach (ZipArchiveEntry e in zip.Entries)
                {
                    string name = e.FullName.Replace('\\', '/');
                    if (name.EndsWith("/")) continue;
                    string shown = display.Length == 0 ? name : display + " > " + name;
                    ZipArchiveEntry entry = e;
                    try
                    {
                        CheckName(r, shown, name, false, true);
                        ScanItem(r, shown, name, entry.Length, delegate { return entry.Open(); }, depth + 1, false);
                    }
                    catch (Exception ex)
                    {
                        r.Add(Severity.Caution, "unreadable", shown, 0, "読めませんでした（" + ex.Message + "）", null);
                    }
                }
            }
        }

        // =====================================================================
        // unitypackage（gzip された tar。中は <GUID>/asset, <GUID>/pathname, ...）
        // =====================================================================

        static void ScanUnityPackage(ScanReport r, string display, Func<Stream> open)
        {
            // 1周目: GUID ごとの行き先（pathname）を集める
            Dictionary<string, List<string>> paths = new Dictionary<string, List<string>>();
            using (Stream raw = open())
            using (GZipStream gz = new GZipStream(raw, CompressionMode.Decompress))
            using (BufferedStream bs = new BufferedStream(gz, 1 << 16))
            {
                ReadTar(bs, delegate(string name, long size, SubStream body)
                {
                    string guid, rest;
                    if (!SplitEntry(name, out guid, out rest)) return;
                    if (rest != "pathname") return;
                    bool truncated;
                    byte[] data = ReadUpTo(body, 64 * 1024, out truncated);
                    string text = Encoding.UTF8.GetString(data);
                    int nl = text.IndexOf('\n');
                    if (nl >= 0) text = text.Substring(0, nl);
                    text = text.TrimEnd('\r').Replace('\\', '/');
                    List<string> list;
                    if (!paths.TryGetValue(guid, out list)) { list = new List<string>(); paths[guid] = list; }
                    if (!list.Contains(text)) list.Add(text);
                });
            }

            string prefix = display.Length == 0 ? "" : display + " > ";

            foreach (KeyValuePair<string, List<string>> kv in paths)
            {
                foreach (string p in kv.Value) CheckName(r, prefix + p, p, true, false);
                if (kv.Value.Count > 1)
                    r.Add(Severity.Warning, "conflicting-path", prefix + kv.Value[0], 0,
                          "同じ GUID に行き先が複数書かれています（検査をごまかす細工の可能性）: " + string.Join(" / ", kv.Value.ToArray()), null);
            }

            // 2周目: 中身（asset）を調べる
            int offSpec = 0;
            using (Stream raw = open())
            using (GZipStream gz = new GZipStream(raw, CompressionMode.Decompress))
            using (BufferedStream bs = new BufferedStream(gz, 1 << 16))
            {
                ReadTar(bs, delegate(string name, long size, SubStream body)
                {
                    string guid, rest;
                    if (!SplitEntry(name, out guid, out rest))
                    {
                        offSpec++;
                        ScanLeaf(r, prefix + "(規格外) " + name, name, size, body);
                        return;
                    }
                    if (rest != "asset") return;

                    List<string> list;
                    if (!paths.TryGetValue(guid, out list) || list.Count == 0)
                    {
                        list = new List<string>();
                        list.Add("(行き先なし)/" + guid);
                    }

                    if (list.Count == 1)
                    {
                        string p = list[0];
                        string ext = NormExt(p);
                        if (ext == ".unitypackage" || ext == ".zip")
                        {
                            bool truncated;
                            byte[] data = ReadUpTo(body, MaxNestedArchiveBytes, out truncated);
                            if (truncated)
                                r.Add(Severity.Caution, "nested-too-big", prefix + p, 0, "入れ子の圧縮ファイルが大きすぎるので、この中は検査していません", null);
                            else
                                ScanItem(r, prefix + p, p, data.Length, delegate { return new MemoryStream(data, false); }, 2, true);
                        }
                        else
                        {
                            ScanLeaf(r, prefix + p, p, size, body);
                        }
                    }
                    else
                    {
                        // 行き先が食い違うときは、どの拡張子としても調べる
                        bool truncated;
                        byte[] data = ReadUpTo(body, MaxDllBytes, out truncated);
                        foreach (string p in list)
                            ScanLeaf(r, prefix + p, p, data.Length, new MemoryStream(data, false));
                    }
                });
            }

            if (offSpec > 0)
                r.Add(Severity.Caution, "off-spec", display.Length == 0 ? "(パッケージ全体)" : display, 0,
                      "unitypackage の決まりに合わないファイルが " + offSpec + " 個入っています", null);
        }

        static bool SplitEntry(string name, out string guid, out string rest)
        {
            guid = null; rest = null;
            string n = name.Replace('\\', '/');
            while (n.StartsWith("./")) n = n.Substring(2);
            int slash = n.IndexOf('/');
            if (slash <= 0 || slash == n.Length - 1) return false;
            guid = n.Substring(0, slash);
            rest = n.Substring(slash + 1);
            if (rest.IndexOf('/') >= 0) return false;
            return true;
        }

        // ---- tar ----

        sealed class SubStream : Stream
        {
            readonly Stream _inner;
            long _left;
            public SubStream(Stream inner, long length) { _inner = inner; _left = length; }
            public override int Read(byte[] buffer, int offset, int count)
            {
                if (_left <= 0) return 0;
                if (count > _left) count = (int)_left;
                int n = _inner.Read(buffer, offset, count);
                if (n <= 0) { _left = 0; return 0; }
                _left -= n;
                return n;
            }
            public void Drain()
            {
                byte[] buf = new byte[1 << 16];
                while (Read(buf, 0, buf.Length) > 0) { }
            }
            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        }

        static void ReadTar(Stream s, Action<string, long, SubStream> onFile)
        {
            byte[] hdr = new byte[512];
            byte[] pad = new byte[512];
            string longName = null;
            while (true)
            {
                if (!ReadExact(s, hdr, 512)) break;
                bool zero = true;
                for (int i = 0; i < 512; i++) if (hdr[i] != 0) { zero = false; break; }
                if (zero) break;

                string name = TarString(hdr, 0, 100);
                long size = TarNumber(hdr, 124, 12);
                if (size < 0) throw new InvalidDataException("tar のサイズ欄が不正です");
                char type = (char)hdr[156];
                bool ustar = hdr[257] == 'u' && hdr[258] == 's' && hdr[259] == 't' && hdr[260] == 'a' && hdr[261] == 'r';
                if (ustar)
                {
                    string pre = TarString(hdr, 345, 155);
                    if (pre.Length > 0) name = pre + "/" + name;
                }

                SubStream body = new SubStream(s, size);
                if (type == 'L')
                {
                    bool t;
                    longName = Encoding.UTF8.GetString(ReadUpTo(body, 64 * 1024, out t)).TrimEnd('\0', '\n');
                }
                else if (type == 'x')
                {
                    bool t;
                    string pax = Encoding.UTF8.GetString(ReadUpTo(body, 256 * 1024, out t));
                    foreach (string rec in pax.Split('\n'))
                    {
                        int sp = rec.IndexOf(' ');
                        if (sp < 0) continue;
                        string kvp = rec.Substring(sp + 1);
                        if (kvp.StartsWith("path=")) longName = kvp.Substring(5);
                    }
                }
                else if (type == 'g')
                {
                    // 全体向けの拡張ヘッダー。使わない。
                }
                else
                {
                    if (longName != null) { name = longName; longName = null; }
                    if (type == '0' || type == '\0' || type == '7') onFile(name, size, body);
                }
                body.Drain();
                int rem = (int)(size % 512);
                if (rem != 0 && !ReadExact(s, pad, 512 - rem)) break;
            }
        }

        static bool ReadExact(Stream s, byte[] buf, int count)
        {
            int got = 0;
            while (got < count)
            {
                int n = s.Read(buf, got, count - got);
                if (n <= 0) return false;
                got += n;
            }
            return true;
        }

        static string TarString(byte[] b, int off, int len)
        {
            int end = off;
            while (end < off + len && b[end] != 0) end++;
            return Encoding.UTF8.GetString(b, off, end - off);
        }

        static long TarNumber(byte[] b, int off, int len)
        {
            if ((b[off] & 0x80) != 0)
            {
                long v = b[off] & 0x7F;
                for (int i = 1; i < len; i++) v = (v << 8) | b[off + i];
                return v;
            }
            long n = 0;
            for (int i = off; i < off + len; i++)
            {
                byte c = b[i];
                if (c == 0 || c == (byte)' ') { if (n > 0) break; else continue; }
                if (c < (byte)'0' || c > (byte)'7') break;
                n = (n << 3) + (c - (byte)'0');
            }
            return n;
        }

        static byte[] ReadUpTo(Stream s, long cap, out bool truncated)
        {
            truncated = false;
            MemoryStream ms = new MemoryStream();
            byte[] buf = new byte[1 << 16];
            long total = 0;
            while (true)
            {
                long room = cap - total;
                if (room <= 0)
                {
                    if (s.Read(buf, 0, 1) > 0) truncated = true;
                    break;
                }
                int want = room < buf.Length ? (int)room : buf.Length;
                int n = s.Read(buf, 0, want);
                if (n <= 0) break;
                ms.Write(buf, 0, n);
                total += n;
            }
            return ms.ToArray();
        }

        // =====================================================================
        // 名前の検査
        // =====================================================================

        static string NormExt(string path)
        {
            // Windows は末尾の「.」や空白を落として保存するので、"Evil.cs." は "Evil.cs" になる。それに合わせる。
            string p = path.TrimEnd(' ', '.', '\t');
            int slash = Math.Max(p.LastIndexOf('/'), p.LastIndexOf('\\'));
            int dot = p.LastIndexOf('.');
            if (dot < 0 || dot < slash) return "";
            return p.Substring(dot).ToLowerInvariant();
        }

        static void CheckName(ScanReport r, string shown, string path, bool unityPath, bool archiveEntry)
        {
            foreach (char c in path)
            {
                if (c == '‮' || c == '‭' || (c >= '⁦' && c <= '⁩') || c == '‏' || c == '‎' || (c < ' ' && c != '\t'))
                {
                    r.Add(Severity.Danger, "name-disguise", shown, 0, "ファイル名に、文字の並びを入れ替えて表示させる制御文字が入っています（拡張子が実際と違って見えます）", null);
                    break;
                }
            }
            try
            {
                if (DoubleExt.IsMatch(path.TrimEnd(' ', '.')))
                    r.Add(Severity.Danger, "double-ext", shown, 0, "画像や文書の拡張子のあとに、実行ファイルの拡張子が付いた名前です（二重の拡張子）", null);
            }
            catch (RegexMatchTimeoutException) { }

            string[] segs = path.Split('/');
            bool trailing = false;
            bool dotdot = false;
            foreach (string seg in segs)
            {
                if (seg == "..") dotdot = true;
                if (seg.Length > 0 && seg != "." && seg != ".." && (seg.EndsWith(" ") || seg.EndsWith("."))) trailing = true;
            }
            if (trailing)
                r.Add(Severity.Warning, "trailing-dot", shown, 0, "名前の末尾に「.」や空白があります（保存時に消えて、別の拡張子になる細工の可能性）", null);

            if (unityPath)
            {
                bool rooted = path.StartsWith("/") || path.IndexOf(':') >= 0;
                if (dotdot || rooted)
                    r.Add(Severity.Danger, "path-escape", shown, 0, "プロジェクトの外に書き込もうとする行き先です", null);
                else if (!path.StartsWith("Assets/") && !path.StartsWith("Packages/") && path != "Assets" && path != "Packages")
                    r.Add(Severity.Warning, "odd-root", shown, 0, "Assets / Packages 以外に入ろうとする行き先です", null);
                else if (path.StartsWith("Packages/com.vrchat.") || path.StartsWith("Packages/com.unity."))
                    r.Add(Severity.Caution, "overwrite-package", shown, 0, "VRChat SDK や Unity 標準のパッケージの場所に入ります（既存のファイルを置き換える可能性）", null);
            }
            else if (archiveEntry && (dotdot || path.StartsWith("/") || path.IndexOf(':') >= 0))
            {
                r.Add(Severity.Danger, "path-escape", shown, 0, "展開先の外に書き込もうとする名前です", null);
            }
        }

        // =====================================================================
        // 1ファイルの検査
        // =====================================================================

        static void ScanLeaf(ScanReport r, string shown, string name, long size, Stream s)
        {
            r.FileCount++;
            string ext = NormExt(name);
            bool truncated;

            if (ext == ".cs")
            {
                byte[] data = ReadUpTo(s, MaxScriptBytes, out truncated);
                ScanScript(r, shown, data, truncated);
                return;
            }
            if (ext == ".dll")
            {
                byte[] data = ReadUpTo(s, MaxDllBytes, out truncated);
                ScanBinary(r, shown, data, truncated, true);
                return;
            }
            if (Array.IndexOf(DangerExts, ext) >= 0)
            {
                r.ExecutableCount++;
                r.Add(Severity.Danger, "exec-file", shown, 0, "開くだけで動くファイル（" + ext + "）が入っています。アセットには不要です。絶対に開かないでください", null);
                return;
            }
            if (Array.IndexOf(ExecExts, ext) >= 0)
            {
                r.ExecutableCount++;
                r.Add(Severity.Warning, "exec-file", shown, 0, "実行ファイルやスクリプト（" + ext + "）が入っています。配布元が説明していない限り、開かないでください", null);
                if (ext == ".exe" || ext == ".com")
                {
                    byte[] data = ReadUpTo(s, MaxDllBytes, out truncated);
                    ScanBinary(r, shown, data, truncated, false);
                }
                return;
            }
            if (ext == ".url")
            {
                // 行き先を読む。ふつうの https なら参考情報、それ以外（PC 内のファイルを指すなど）は要確認。
                string body = DecodeText(ReadUpTo(s, 64 * 1024, out truncated));
                string target = null;
                foreach (string line in body.Split('\n'))
                {
                    string t = line.Trim();
                    if (t.StartsWith("URL=", StringComparison.OrdinalIgnoreCase)) { target = t.Substring(4).Trim(); break; }
                }
                // vcc:// は VCC / ALCOM にリポジトリを足すための決まった書き方（BOOTH の商品によく入っている）
                bool web = target != null && (target.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || target.StartsWith("vcc://", StringComparison.OrdinalIgnoreCase));
                if (web)
                    r.Add(Severity.Info, "shortcut", shown, 0, "ショートカットです。行き先: " + Shorten(target, 120), null);
                else
                    r.Add(Severity.Warning, "shortcut", shown, 0, "ショートカットですが、行き先がふつうの Web ページではありません: " + (target == null ? "(読めません)" : Shorten(target, 120)), null);
                return;
            }
            if (ext == ".rsp")
            {
                r.Add(Severity.Caution, "compiler-option", shown, 0, "コンパイルの設定を変えるファイルです（安全でないコードを許可する設定などに使われます）", null);
                return;
            }

            // それ以外（画像、モデルなど）: 先頭だけ読んで、実行ファイルが化けていないか見る
            byte[] head = ReadUpTo(s, HeadBytes, out truncated);
            if (LooksLikePe(head) && AddDeepFile(r, shown, head))
            {
                r.ExecutableCount++;
            }
            else if (LooksLikePe(head))
            {
                r.ExecutableCount++;
                r.Add(Severity.Danger, "disguised-exe", shown, 0, "拡張子は " + (ext.Length == 0 ? "なし" : ext) + " ですが、中身は Windows の実行ファイルです（拡張子と中身が合っていません）", null);
            }
        }

        static string Shorten(string s, int max)
        {
            return s.Length <= max ? s : s.Substring(0, max) + " …";
        }

        /// Windows のプログラムの種類（ヘッダーの Subsystem）。1 はカーネルで動くドライバー、10〜13 は PC の起動時に動くもの（EFI）。
        /// 読めないときは 0。
        static int PeKind(byte[] h)
        {
            if (h.Length < 0x40 || h[0] != (byte)'M' || h[1] != (byte)'Z') return 0;
            int pe = BitConverter.ToInt32(h, 0x3C);
            if (pe <= 0 || pe > h.Length - (24 + 70)) return 0;
            if (h[pe] != (byte)'P' || h[pe + 1] != (byte)'E' || h[pe + 2] != 0 || h[pe + 3] != 0) return 0;
            return BitConverter.ToUInt16(h, pe + 24 + 68);
        }

        /// ドライバーや EFI のプログラムなら、指摘を足して true を返す。拡張子は当てにしない（中身の形で見る）。
        static bool AddDeepFile(ScanReport r, string shown, byte[] head)
        {
            int kind = PeKind(head);
            if (kind == 1)
            {
                r.Add(Severity.Danger, "driver-file", shown, 0, "Windows の中心部（カーネル）で動くドライバーの形式のファイルです。アセットには不要です。組み込まれると、どのソフトからも止められません", null);
                return true;
            }
            if (kind >= 10 && kind <= 13)
            {
                r.Add(Severity.Danger, "efi-file", shown, 0, "PC の起動時に Windows より先に動くプログラム（EFI）の形式のファイルです。アセットには不要です", null);
                return true;
            }
            return false;
        }

        static bool LooksLikePe(byte[] h)
        {
            if (h.Length < 0x40 || h[0] != (byte)'M' || h[1] != (byte)'Z') return false;
            int pe = BitConverter.ToInt32(h, 0x3C);
            if (pe <= 0 || pe > h.Length - 4) return pe > 0 && pe < 0x10000;  // 先頭 4KB より後ろにあるなら MZ だけで判断
            return h[pe] == (byte)'P' && h[pe + 1] == (byte)'E' && h[pe + 2] == 0 && h[pe + 3] == 0;
        }

        // ---- スクリプト ----

        static void ScanScript(ScanReport r, string path, byte[] data, bool truncated)
        {
            r.ScriptCount++;
            if (truncated)
                r.Add(Severity.Warning, "too-big", path, 0, "スクリプトが大きすぎて、途中までしか検査していません", null);

            string text = DecodeText(data);
            List<int> uLines = new List<int>();
            List<int> xLines = new List<int>();
            List<KeyValuePair<int, string>> built = new List<KeyValuePair<int, string>>();
            string norm;
            try
            {
                norm = Normalize(text, uLines, xLines, built);
            }
            catch (RegexMatchTimeoutException)
            {
                norm = text;
                r.Add(Severity.Caution, "timeout", path, 0, "検査に時間がかかりすぎたため、一部の確認を省きました", null);
            }

            int[] starts = LineStarts(norm);
            HashSet<string> tags = new HashSet<string>();
            Severity fileMax = Severity.Info;

            foreach (int line in uLines)
                r.Add(Severity.Warning, "unicode-escape", path, line, "英数字を \\u の形で書いています（機能の名前が検査から見えにくくなる書き方）", LineText(norm, starts, line));
            if (uLines.Count > 0) { tags.Add("OBFUSCATE"); fileMax = Severity.Warning; }
            foreach (int line in xLines)
                r.Add(Severity.Caution, "hex-escape", path, line, "文字を \\x の形で書いています（文字列が検査から見えにくくなる書き方）", LineText(norm, starts, line));
            foreach (KeyValuePair<int, string> b in built)
                r.Add(Severity.Warning, "built-string", path, b.Key, "文字や数字を並べたり逆さにしたりして「" + Shorten(b.Value, 60) + "」という言葉を組み立てています（名前が検査から見えにくくなる書き方）", LineText(norm, starts, b.Key));
            if (built.Count > 0) { tags.Add("OBFUSCATE"); fileMax = Severity.Warning; }

            string lower = norm.ToLowerInvariant();
            foreach (Rule rule in Rules)
            {
                if (rule.Hints != null)
                {
                    bool any = false;
                    foreach (string h in rule.Hints)
                        if (lower.IndexOf(h, StringComparison.Ordinal) >= 0) { any = true; break; }
                    if (!any) continue;
                }
                int total = 0;
                int lastLine = -1;
                Finding last = null;
                try
                {
                    for (Match m = rule.Regex.Match(norm); m.Success; m = m.NextMatch())
                    {
                        int line = LineOf(starts, m.Index);
                        if (line == lastLine) continue;  // 同じ行は1回だけ数える
                        lastLine = line;
                        total++;
                        if (total <= MaxPerRule)
                            last = r.Add(rule.Severity, rule.Id, path, line, rule.Message, LineText(norm, starts, line));
                        if (total >= 500) break;
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    r.Add(Severity.Caution, "timeout", path, 0, "検査に時間がかかりすぎたため、一部の確認を省きました", null);
                }
                if (total > 0)
                {
                    tags.Add(rule.Tag);
                    if (rule.Severity > fileMax) fileMax = rule.Severity;
                    if (total > MaxPerRule && last != null) last.Message += "（ほか " + (total - MaxPerRule) + " か所）";
                }
            }

            // 長すぎる行（難読化の目印）
            for (int i = 0; i < starts.Length; i++)
            {
                int end = i + 1 < starts.Length ? starts[i + 1] : norm.Length;
                if (end - starts[i] > 4000 && !tags.Contains("B64"))
                {
                    r.Add(Severity.Caution, "long-line", path, i + 1, "極端に長い行があります（読みにくくする加工の可能性）", null);
                    break;
                }
            }

            fileMax = FindMarks(r, path, norm, lower, starts, tags, fileMax);
            ApplyCombos(r, path, tags, fileMax, false);
            foreach (string t in tags) r.Tag(t, path);
            if (tags.Contains("AUTORUN")) r.AutoRunScriptCount++;

            try
            {
                for (Match m = UrlHost.Match(norm); m.Success; m = m.NextMatch())
                {
                    if (r.HostSet.Count >= 60) break;
                    if (r.HostSet.Add(m.Groups[1].Value)) r.Hosts.Add(m.Groups[1].Value);
                }
            }
            catch (RegexMatchTimeoutException) { }
        }

        // 目印の決まりを調べて、見つけた場所（文字の位置）を返す。無ければ -1。
        static int MarkAt(string tag, string norm, string lower)
        {
            foreach (Rule rule in Marks)
            {
                if (rule.Tag != tag) continue;
                bool any = false;
                foreach (string h in rule.Hints)
                    if (lower.IndexOf(h, StringComparison.Ordinal) >= 0) { any = true; break; }
                if (!any) return -1;
                try
                {
                    Match m = rule.Regex.Match(norm);
                    return m.Success ? m.Index : -1;
                }
                catch (RegexMatchTimeoutException) { return -1; }
            }
            return -1;
        }

        static Rule FindMark(string tag)
        {
            foreach (Rule rule in Marks) if (rule.Tag == tag) return rule;
            return null;
        }

        // 2つの目印が、maxLines 行以内の近さで両方あるか。
        static bool MarksNear(string tagA, string tagB, string norm, string lower, int[] starts, int maxLines)
        {
            if (MarkAt(tagA, norm, lower) < 0 || MarkAt(tagB, norm, lower) < 0) return false;
            Rule a = FindMark(tagA), b = FindMark(tagB);
            try
            {
                List<int> linesA = new List<int>();
                for (Match m = a.Regex.Match(norm); m.Success && linesA.Count < 60; m = m.NextMatch()) linesA.Add(LineOf(starts, m.Index));
                int seen = 0;
                for (Match m = b.Regex.Match(norm); m.Success && seen < 60; m = m.NextMatch(), seen++)
                {
                    int line = LineOf(starts, m.Index);
                    foreach (int la in linesA)
                        if (Math.Abs(la - line) <= maxLines) return true;
                }
            }
            catch (RegexMatchTimeoutException) { }
            return false;
        }

        // 素直な書き方を避けた形（削除を名前で呼ぶ、ドライブ文字を順に試す、ユーザーフォルダを消す）を見つける。
        // 削除の処理があるファイルでだけ調べるので、ふつうのファイルでは時間がかからない。
        static Severity FindMarks(ScanReport r, string path, string norm, string lower, int[] starts, HashSet<string> tags, Severity fileMax)
        {
            // Delete( と書かずに、名前の文字列から削除の機能を呼ぶ書き方
            if (!tags.Contains("DELETE"))
            {
                int at = MarkAt("DELSTR", norm, lower);
                if (at >= 0 && MarkAt("REFLMETHOD", norm, lower) >= 0)
                {
                    int line = LineOf(starts, at);
                    r.Add(Severity.Caution, "delete-by-name", path, line, "削除の機能を、名前の文字列で遠回しに呼び出せる形です", LineText(norm, starts, line));
                    tags.Add("DELETE");
                    if (Severity.Caution > fileMax) fileMax = Severity.Caution;
                }
            }

            // 型もメソッドも名前を変数で渡していて、どの機能を呼ぶのかが実行するまで分からない書き方。
            // 名前を暗号化して隠されると中身は読めないので、文字を加工する処理（復号の目印）があり、
            // 自動で動くファイルに限って確認を求める。
            // （Unity の内部機能を名前の表から呼ぶだけの、よくあるエディタ拡張は当てないため）
            if (tags.Contains("AUTORUN") && !tags.Contains("REFLECT"))
            {
                int at = MarkAt("DYNTYPE", norm, lower);
                if (at >= 0 && MarkAt("DYNMEMBER", norm, lower) >= 0 && MarkAt("INVOKE", norm, lower) >= 0 && MarkAt("DECODE", norm, lower) >= 0)
                {
                    int line = LineOf(starts, at);
                    r.Add(Severity.Warning, "blind-reflect", path, line, "どの機能を呼び出すのかが、実行するまで分からない書き方です（名前を変数で渡しています）。インポートした直後に自動で動く作りなので、中身を確かめてください", LineText(norm, starts, line));
                    tags.Add("REFLECT");
                    if (Severity.Warning > fileMax) fileMax = Severity.Warning;
                }
            }

            // ディスクを丸ごと開く指定と、書き込みの指定が同じファイルにあるとき。
            // ファイルを1つずつ消すのではなく、ディスクの中身そのもの（起動に使う部分も含む）を上書きできる。
            // 読むだけ（容量や型番を調べる）なら「要確認」のまま。
            if (tags.Contains("RAWDISK"))
            {
                int at = MarkAt("RAWWRITE", norm, lower);
                if (at >= 0)
                {
                    int line = LineOf(starts, at);
                    r.Add(Severity.Danger, "combo-raw-disk-write", path, line, "ディスクを丸ごと直接開く指定と、書き込みの指定が同じファイルにあります。ディスクの中身そのものを上書きできる形です（ごみ箱には残らず、PC が起動しなくなることがあります）", LineText(norm, starts, line));
                    fileMax = Severity.Danger;
                }
            }

            if (!tags.Contains("DELETE")) return fileMax;

            // ドライブの一覧を取る機能を使わずに、ドライブ文字を順に試す書き方
            if (!tags.Contains("DRIVES"))
            {
                int at = MarkAt("LETTERS", norm, lower);
                if (at >= 0 && (tags.Contains("DRIVEINFO") || MarkAt("ROOTJOIN", norm, lower) >= 0))
                {
                    int line = LineOf(starts, at);
                    r.Add(Severity.Warning, "drive-letter-loop", path, line, "ドライブ文字を A から Z まで順に試して、各ドライブの場所を作る形です（全ドライブを調べるのと同じ）", LineText(norm, starts, line));
                    tags.Add("DRIVES");
                    if (Severity.Warning > fileMax) fileMax = Severity.Warning;
                }
            }

            // ドライブを全部回らなくても、ユーザーフォルダの中を消せば被害は同じ
            if (tags.Contains("AUTORUN"))
            {
                // 一覧と、中身ごとの削除が近くにあるときだけ（離れた場所で別の用途に使っているだけの道具を巻き込まないため）
                int at = MarkAt("HOME", norm, lower);
                if (at >= 0 && MarksNear("ENUMDIRS", "RDEL", norm, lower, starts, 15))
                {
                    int line = LineOf(starts, at);
                    r.Add(Severity.Danger, "combo-home-wipe", path, line, "ユーザーフォルダやドライブ直下のフォルダを一覧して中身ごと消せる形で、インポートした直後に自動で動く作りです", LineText(norm, starts, line));
                    fileMax = Severity.Danger;
                }
            }
            return fileMax;
        }

        static void ApplyCombos(ScanReport r, string path, HashSet<string> tags, Severity fileMax, bool binary)
        {
            // DLL は名前の手がかりだけで中身を読めていないので、組み合わせの判定を1段弱くする
            Severity strong = binary ? Severity.Warning : Severity.Danger;

            if (tags.Contains("DRIVES") && tags.Contains("DELETE"))
            {
                // 「危険」にするのは、まとめて消せる形（フォルダやファイルの一覧、中身ごとの削除）か、
                // 隠す書き方が一緒にあるときだけ。ドライブの一覧を出す画面と、一時ファイル1つの削除が
                // 同じファイルにあるだけの普通の道具を「危険」にしないため。
                bool bulk = binary || tags.Contains("ENUM") || tags.Contains("RECURSE") || tags.Contains("OBFUSCATE") || tags.Contains("REFLECT");
                if (bulk)
                {
                    r.Add(strong, "combo-drive-wipe", path, 0, "全ドライブを調べる処理と、削除の処理が同じファイルにあります。全ドライブのファイルをまとめて消せる形です", null);
                    if (strong > fileMax) fileMax = strong;
                }
                else
                {
                    r.Add(Severity.Warning, "combo-drive-delete", path, 0, "全ドライブを調べる処理と、削除の処理が同じファイルにあります（まとめて消す形は見つかっていません）", null);
                    if (Severity.Warning > fileMax) fileMax = Severity.Warning;
                }
            }
            if (tags.Contains("DESTROY") && !binary && (tags.Contains("PROCESS") || tags.Contains("SHELL") || tags.Contains("EXENAME")))
            {
                // まとめて消すコマンドの文字列は、それを実行できる手段（プログラムの起動、.bat などの書き出し）が
                // 同じファイルにあるときに「危険」にする。説明文やコメントに書いてあるだけなら「要確認」にとどめる。
                r.Add(Severity.Danger, "combo-shell-destroy", path, 0, "ファイルをまとめて消すコマンドと、それを実行できる手段が同じファイルにあります", null);
                fileMax = Severity.Danger;
            }
            if (tags.Contains("DRIVER") && !binary && (tags.Contains("PROCESS") || tags.Contains("PINVOKE") || tags.Contains("NATIVE") || tags.Contains("ELEVATE")))
            {
                // ドライバーを組み込む操作の言葉は、それを実行できる手段（プログラムの起動、Windows の機能の直接呼び出し）が
                // 同じファイルにあるときに止める。説明文に書いてあるだけなら「要確認」にとどめる。
                r.Add(Severity.Danger, "combo-driver-load", path, 0, "Windows の中心部（カーネル）で動くドライバーを組み込める形です。組み込まれたあとは、この検査を含めてどのソフトからも止められません", null);
                fileMax = Severity.Danger;
            }
            if (tags.Contains("BOOT") && !binary && (tags.Contains("DELETE") || tags.Contains("PROCESS") || tags.Contains("ELEVATE") || tags.Contains("RAWDISK") || tags.Contains("NATIVE")))
            {
                r.Add(Severity.Danger, "combo-boot-tamper", path, 0, "Windows の起動に使う領域を、書き換えたり消したりできる形です。壊れると PC が起動しなくなります", null);
                fileMax = Severity.Danger;
            }
            if (tags.Contains("B64") && tags.Contains("DYNLOAD"))
            {
                r.Add(strong, "combo-hidden-code", path, 0, "隠して埋め込んだデータを、プログラムとして読み込んで実行できる形です", null);
                if (strong > fileMax) fileMax = strong;
            }
            if (tags.Contains("NET") && tags.Contains("DYNLOAD"))
            {
                r.Add(strong, "combo-download-run", path, 0, "インターネットから取ってきたプログラムを、その場で実行できる形です", null);
                if (strong > fileMax) fileMax = strong;
            }
            if (tags.Contains("NET") && tags.Contains("PROCESS"))
            {
                r.Add(Severity.Warning, "combo-download-start", path, 0, "ダウンロードしたものを起動できる形です", null);
                if (Severity.Warning > fileMax) fileMax = Severity.Warning;
            }
            if (tags.Contains("SHELL") && tags.Contains("PROCESS"))
            {
                r.Add(Severity.Warning, "combo-shell", path, 0, "コマンドプロンプトや PowerShell を起動して、命令を実行できる形です", null);
                if (Severity.Warning > fileMax) fileMax = Severity.Warning;
            }
            if (tags.Contains("OUTSIDE") && tags.Contains("RECURSE") && tags.Contains("DELETE"))
            {
                r.Add(Severity.Warning, "combo-outside-delete", path, 0, "プロジェクトの外の場所を扱い、フォルダを中身ごと消せる形です", null);
                if (Severity.Warning > fileMax) fileMax = Severity.Warning;
            }
            if (tags.Contains("CRYPTO") && tags.Contains("ENUM") && (tags.Contains("OUTSIDE") || tags.Contains("DRIVES")))
            {
                r.Add(Severity.Warning, "combo-ransom", path, 0, "プロジェクトの外のファイルを一覧して、暗号化できる形です", null);
                if (Severity.Warning > fileMax) fileMax = Severity.Warning;
            }
            if (tags.Contains("AUTORUN") && fileMax >= Severity.Warning)
            {
                r.Add(fileMax, "combo-auto-run", path, 0, "このファイルは、インポートした直後に自動で動く作りです。上の処理がボタンを押さなくても走る可能性があります", null);
            }
        }

        static string DecodeText(byte[] d)
        {
            if (d.Length >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) return Encoding.UTF8.GetString(d, 3, d.Length - 3);
            if (d.Length >= 2 && d[0] == 0xFF && d[1] == 0xFE) return Encoding.Unicode.GetString(d, 2, d.Length - 2);
            if (d.Length >= 2 && d[0] == 0xFE && d[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(d, 2, d.Length - 2);
            // BOM なしの UTF-16 かどうかを、0 のバイトの多さで見分ける
            int zeros = 0;
            int look = Math.Min(d.Length, 2000);
            for (int i = 1; i < look; i += 2) if (d[i] == 0) zeros++;
            if (look >= 16 && zeros > look / 4) return Encoding.Unicode.GetString(d);
            return Encoding.UTF8.GetString(d);
        }

        // 見つけやすい形に直す: \\u や \\x で書いた文字を元の文字に戻し、足し算で分割した文字列をつなぐ。
        // 改行の数は変えない（行番号がずれないように）。
        static string Normalize(string text, List<int> uLines, List<int> xLines, List<KeyValuePair<int, string>> built)
        {
            string t = text.IndexOf("\\u", StringComparison.Ordinal) < 0 ? text : UEscape.Replace(text, delegate(Match m)
            {
                char c = (char)Convert.ToInt32(m.Groups[2].Value, 16);
                if (c == '\r' || c == '\n' || c == '"' || c == '\\') return m.Value;
                if (c < 0x80 && (char.IsLetterOrDigit(c) || c == '_') && uLines.Count < 5) uLines.Add(CountLine(text, m.Index));
                return m.Groups[1].Value + c;
            });
            string before = t;
            if (t.IndexOf("\\x", StringComparison.Ordinal) >= 0) t = XEscape.Replace(t, delegate(Match m)
            {
                char c = (char)Convert.ToInt32(m.Groups[2].Value, 16);
                if (c == '\r' || c == '\n' || c == '"' || c == '\\') return m.Value;
                if (c >= 0x20 && c < 0x7F && xLines.Count < 3) xLines.Add(CountLine(before, m.Index));
                return m.Groups[1].Value + c;
            });
            return ExpandBuilt(JoinConcats(t), built);
        }

        sealed class Insert
        {
            public int At;
            public string Text;
        }

        // 文字を1つずつ並べる、数字（文字コード）を並べる、string.Concat / Join、逆さの文字列、短い Base64、
        // といった形で組み立てた言葉を元に戻し、その場所の直前に "..." として書き足す。
        // 元の文は消さず、改行も足さないので、行番号はずれない。
        static string ExpandBuilt(string t, List<KeyValuePair<int, string>> built)
        {
            List<Insert> ins = new List<Insert>();
            StringBuilder sb = new StringBuilder();

            if (t.IndexOf('\'') >= 0)
            {
                for (Match m = CharSeq.Match(t); m.Success; m = m.NextMatch())
                {
                    sb.Length = 0;
                    bool ok = true;
                    for (Match c = CharLit.Match(m.Value); c.Success; c = c.NextMatch())
                    {
                        string v = c.Groups[1].Value;
                        if (v.Length != 1) { ok = false; break; }
                        sb.Append(v[0]);
                    }
                    if (ok) AddInsert(ins, m.Index, sb.ToString());
                }
            }

            if (t.IndexOf("byte", StringComparison.OrdinalIgnoreCase) >= 0 || t.IndexOf("char", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                for (Match m = NumSeq.Match(t); m.Success; m = m.NextMatch())
                {
                    sb.Length = 0;
                    bool ok = true;
                    int letters = 0;
                    for (Match n = NumLit.Match(m.Groups[1].Value); n.Success; n = n.NextMatch())
                    {
                        string v = n.Value;
                        int code = v.Length > 1 && (v[1] == 'x' || v[1] == 'X') ? Convert.ToInt32(v.Substring(2), 16) : int.Parse(v);
                        if (code < 0x20 || code > 0x7E) { ok = false; break; }
                        if (char.IsLetter((char)code)) letters++;
                        sb.Append((char)code);
                    }
                    if (ok && letters >= 3) AddInsert(ins, m.Index, sb.ToString());
                }
            }

            if (t.IndexOf("Concat", StringComparison.Ordinal) >= 0 || t.IndexOf("Join", StringComparison.Ordinal) >= 0)
            {
                for (Match m = JoinCall.Match(t); m.Success; m = m.NextMatch())
                {
                    List<string> parts = new List<string>();
                    for (Match s = StrLit.Match(m.Groups[2].Value); s.Success; s = s.NextMatch()) parts.Add(s.Groups[1].Value);
                    if (parts.Count < 2) continue;
                    string joined;
                    if (m.Groups[1].Value == "Join")
                    {
                        string sep = parts[0];
                        parts.RemoveAt(0);
                        joined = string.Join(sep, parts.ToArray());
                    }
                    else joined = string.Concat(parts.ToArray());
                    AddInsert(ins, m.Index, joined);
                }
            }

            if (t.IndexOf("Reverse", StringComparison.Ordinal) >= 0)
            {
                for (Match m = ReverseLit.Match(t); m.Success; m = m.NextMatch())
                {
                    char[] chars = m.Groups[1].Value.ToCharArray();
                    Array.Reverse(chars);
                    AddInsert(ins, m.Index, new string(chars));
                }
            }

            if (t.IndexOf("FromBase64String", StringComparison.Ordinal) >= 0)
            {
                for (Match m = B64Lit.Match(t); m.Success; m = m.NextMatch())
                {
                    byte[] raw;
                    try { raw = Convert.FromBase64String(m.Groups[1].Value); }
                    catch (FormatException) { continue; }
                    if (raw.Length < 3) continue;
                    // 1文字おきに 0 が入っていれば UTF-16 とみなす
                    bool wide = raw.Length >= 6 && raw.Length % 2 == 0 && raw[1] == 0 && raw[3] == 0 && raw[5] == 0;
                    AddInsert(ins, m.Index, wide ? Encoding.Unicode.GetString(raw) : Encoding.UTF8.GetString(raw));
                }
            }

            if (ins.Count == 0) return t;
            ins.Sort(delegate(Insert a, Insert b) { return a.At.CompareTo(b.At); });
            StringBuilder o = new StringBuilder(t.Length + ins.Count * 24);
            int pos = 0;
            foreach (Insert i in ins)
            {
                o.Append(t, pos, i.At - pos);
                o.Append(" \"").Append(i.Text).Append("\" ");
                pos = i.At;
                if (built.Count < 5 && Sensitive.IsMatch(i.Text)) built.Add(new KeyValuePair<int, string>(CountLine(t, i.At), i.Text));
            }
            o.Append(t, pos, t.Length - pos);
            return o.ToString();
        }

        static void AddInsert(List<Insert> ins, int at, string text)
        {
            if (text == null || text.Length < 3 || text.Length > 300 || ins.Count >= 2000) return;
            foreach (char c in text)
                if (c < 0x20 || c > 0x7E || c == '"' || c == '\\') return;
            Insert i = new Insert();
            i.At = at; i.Text = text;
            ins.Add(i);
        }

        // 足し算で分割した文字列（"ab" + "cd"）を1つにつなぐ。途中で改行していた分は、その行の終わりにまとめて戻す
        // （つないだ文字列が行で切れず、後ろの行番号もずれないように）。
        static string JoinConcats(string t)
        {
            if (t.IndexOf('+') < 0) return t;
            MatchCollection ms = Concat.Matches(t);
            if (ms.Count == 0) return t;
            StringBuilder sb = new StringBuilder(t.Length);
            int pos = 0;
            int pending = 0;
            foreach (Match m in ms)
            {
                AppendSegment(sb, t, pos, m.Index, ref pending);
                foreach (char c in m.Value) if (c == '\n') pending++;
                pos = m.Index + m.Length;
            }
            AppendSegment(sb, t, pos, t.Length, ref pending);
            if (pending > 0) sb.Append('\n', pending);
            return sb.ToString();
        }

        static void AppendSegment(StringBuilder sb, string t, int from, int to, ref int pending)
        {
            if (pending > 0 && to > from)
            {
                int nl = t.IndexOf('\n', from, to - from);
                if (nl >= 0)
                {
                    sb.Append(t, from, nl - from + 1);
                    sb.Append('\n', pending);
                    pending = 0;
                    from = nl + 1;
                }
            }
            sb.Append(t, from, to - from);
        }

        static int CountLine(string s, int index)
        {
            int line = 1;
            for (int i = 0; i < index && i < s.Length; i++) if (s[i] == '\n') line++;
            return line;
        }

        static int[] LineStarts(string s)
        {
            List<int> list = new List<int>();
            list.Add(0);
            for (int i = 0; i < s.Length; i++) if (s[i] == '\n') list.Add(i + 1);
            return list.ToArray();
        }

        static int LineOf(int[] starts, int index)
        {
            int lo = 0, hi = starts.Length - 1;
            while (lo < hi)
            {
                int mid = (lo + hi + 1) / 2;
                if (starts[mid] <= index) lo = mid; else hi = mid - 1;
            }
            return lo + 1;
        }

        static string LineText(string s, int[] starts, int line)
        {
            if (line < 1 || line > starts.Length) return null;
            int a = starts[line - 1];
            int b = line < starts.Length ? starts[line] : s.Length;
            string t = s.Substring(a, b - a).Replace('\t', ' ').Trim();
            if (t.Length > 150) t = t.Substring(0, 150) + " …";
            return t;
        }

        // ---- DLL / EXE ----
        // ソースが無いので、中に残っている「機能の名前」と「文字列」だけを手がかりにする。

        sealed class BinGroup
        {
            public string Tag;
            public Severity Severity;
            public string What;
            public bool Exact;       // true: 名前の表にある名前と完全一致 / false: 文字列の一部に含まれる（大文字小文字を区別しない）
            public string[] Items;
        }

        // DLL / EXE の中に残った名前や文字列に当てる決まり（PackageScanRules.txt の [binary ...]）
        static BinGroup[] BinGroups;

        static Dictionary<string, int> _binExact;

        static void ScanBinary(ScanReport r, string path, byte[] data, bool truncated, bool isDll)
        {
            if (isDll) r.DllCount++;
            if (truncated)
                r.Add(Severity.Warning, "too-big", path, 0, "大きすぎて、途中までしか検査していません", null);

            bool pe = data.Length > 0x40 && data[0] == (byte)'M' && data[1] == (byte)'Z';
            bool managed = pe && IsManaged(data);
            if (pe) AddDeepFile(r, path, data);

            if (isDll)
            {
                if (!pe)
                    r.Add(Severity.Caution, "dll-not-pe", path, 0, "拡張子は .dll ですが、Windows 用のプログラムの形ではありません", null);
                else if (managed)
                    r.Add(Severity.Caution, "dll", path, 0, "コンパイル済みのプログラム（DLL）です。ソースを読めないので、中に残った名前だけを調べています", null);
                else
                    r.Add(Severity.Warning, "dll-native", path, 0, "機械語のプログラム（ネイティブ DLL）です。中身はほとんど検査できません。配布元を信頼できる場合だけ入れてください", null);
            }

            if (_binExact == null)
            {
                Dictionary<string, int> map = new Dictionary<string, int>(StringComparer.Ordinal);
                for (int g = 0; g < BinGroups.Length; g++)
                    if (BinGroups[g].Exact)
                        foreach (string item in BinGroups[g].Items) map[item] = g;
                _binExact = map;
            }

            List<string>[] hits = new List<string>[BinGroups.Length];
            int n = data.Length;

            // 1バイト文字の並び（名前の表や、ネイティブ DLL が呼ぶ Windows 機能の名前）
            int start = -1;
            for (int i = 0; i <= n; i++)
            {
                bool printable = i < n && data[i] >= 0x20 && data[i] < 0x7F;
                if (printable) { if (start < 0) start = i; continue; }
                if (start >= 0)
                {
                    int len = i - start;
                    if (len >= 5) CheckBinString(Encoding.ASCII.GetString(data, start, Math.Min(len, 2048)), hits);
                    start = -1;
                }
            }

            // 2バイト文字の並び（.NET のプログラムに書かれた文字列）
            start = -1;
            int k = 0;
            while (k < n)
            {
                bool wide = k + 1 < n && data[k] >= 0x20 && data[k] < 0x7F && data[k + 1] == 0;
                if (wide)
                {
                    if (start < 0) start = k;
                    k += 2;
                    continue;
                }
                if (start >= 0)
                {
                    int chars = (k - start) / 2;
                    if (chars >= 5) CheckBinString(Encoding.Unicode.GetString(data, start, Math.Min(chars, 2048) * 2), hits);
                    start = -1;
                }
                k++;
            }
            if (start >= 0)
            {
                int chars = (n - start) / 2;
                if (chars >= 5) CheckBinString(Encoding.Unicode.GetString(data, start, Math.Min(chars, 2048) * 2), hits);
            }

            HashSet<string> tags = new HashSet<string>();
            Severity fileMax = Severity.Info;
            for (int g = 0; g < BinGroups.Length; g++)
            {
                if (hits[g] == null) continue;
                BinGroup grp = BinGroups[g];
                tags.Add(grp.Tag);
                if (grp.Severity > fileMax) fileMax = grp.Severity;
                r.Add(grp.Severity, "bin-" + grp.Tag.ToLowerInvariant(), path, 0, grp.What + "が入っています: " + string.Join(", ", hits[g].ToArray()), null);
            }

            ApplyCombos(r, path, tags, fileMax, true);
            foreach (string t in tags) r.Tag(t, path);
        }

        static void CheckBinString(string s, List<string>[] hits)
        {
            int gi;
            if (_binExact.TryGetValue(s, out gi)) AddHit(hits, gi, s);
            for (int g = 0; g < BinGroups.Length; g++)
            {
                BinGroup grp = BinGroups[g];
                if (grp.Exact) continue;
                foreach (string item in grp.Items)
                    if (s.Length >= item.Length && s.IndexOf(item, StringComparison.OrdinalIgnoreCase) >= 0) AddHit(hits, g, item);
            }
        }

        static void AddHit(List<string>[] hits, int g, string item)
        {
            if (hits[g] == null) hits[g] = new List<string>();
            if (!hits[g].Contains(item)) hits[g].Add(item);
        }

        static bool IsManaged(byte[] d)
        {
            try
            {
                int pe = BitConverter.ToInt32(d, 0x3C);
                if (pe <= 0 || pe + 24 + 240 > d.Length) return false;
                if (d[pe] != (byte)'P' || d[pe + 1] != (byte)'E') return false;
                int opt = pe + 24;
                ushort magic = BitConverter.ToUInt16(d, opt);
                int dirs = opt + (magic == 0x20B ? 112 : 96);
                int cli = dirs + 14 * 8;
                if (cli + 8 > d.Length) return false;
                return BitConverter.ToUInt32(d, cli) != 0;
            }
            catch (Exception) { return false; }
        }


        // =====================================================================
        // 全体のまとめ
        // =====================================================================

        static void Finish(ScanReport r)
        {
            List<string> drives, deletes;
            if (r.TagFiles.TryGetValue("DRIVES", out drives) && r.TagFiles.TryGetValue("DELETE", out deletes))
            {
                bool sameFile = false;
                foreach (string d in drives) if (deletes.Contains(d)) { sameFile = true; break; }
                if (!sameFile)
                    r.Add(Severity.Warning, "combo-drive-wipe-split", "(パッケージ全体)", 0,
                          "全ドライブを調べる処理（" + drives[0] + "）と、削除の処理（" + deletes[0] + "）が別々のファイルにあります。組み合わせると全ドライブの削除ができます", null);
            }
        }

        // =====================================================================
        // 結果の文章
        // =====================================================================

        public static string UsageText()
        {
            return "使い方: 検査したい .unitypackage / .zip / フォルダを scan-package.cmd の上にドラッグ＆ドロップしてください。\r\n" +
                   "        コマンドからは  scan-package.cmd <パス> [<パス> ...]  （-ShowInfo で参考情報も表示）";
        }

        public static string Label(Severity s)
        {
            switch (s)
            {
                case Severity.Danger: return "警告";
                case Severity.Warning: return "要確認";
                case Severity.Caution: return "注意";
                default: return "情報";
            }
        }

        public static string VerdictText(ScanReport r)
        {
            if (r.Error != null) return "検査できませんでした: " + r.Error;
            switch (r.Verdict)
            {
                case Severity.Danger: return "警告 … 被害につながる形があります。配布元と中身を確かめられないなら、インポートしないでください";
                case Severity.Warning: return "要確認 … 下の箇所に納得できるまで、インポートしないでください";
                case Severity.Caution: return "注意 … よくある処理ですが、配布元を信頼できるか確かめてください";
                default:
                    if (!r.HasCode) return "コードなし … スクリプトも DLL も実行ファイルも入っていません";
                    return "目立つ問題なし … コードは入っていますが、被害につながる形は見つかりませんでした";
            }
        }

        /// <summary>人が読む用の結果。showInfo が false のときは「情報」だけのファイルを省く。</summary>
        public static string Format(ScanReport r, bool showInfo)
        {
            StringBuilder sb = new StringBuilder();
            string bar = new string('=', 64);
            sb.AppendLine(bar);
            sb.AppendLine("検査: " + r.Source);
            sb.AppendLine("判定: " + VerdictText(r));
            sb.AppendLine("中身: ファイル " + r.FileCount + " 個 / スクリプト " + r.ScriptCount + " 個（自動で動くもの " + r.AutoRunScriptCount + " 個） / DLL " + r.DllCount + " 個 / 実行ファイル " + r.ExecutableCount + " 個");
            sb.AppendLine(new string('-', 64));

            // ファイルごとにまとめ、重いものから並べる
            List<string> order = new List<string>();
            Dictionary<string, List<Finding>> byPath = new Dictionary<string, List<Finding>>();
            foreach (Finding f in r.Findings)
            {
                List<Finding> list;
                if (!byPath.TryGetValue(f.Path, out list)) { list = new List<Finding>(); byPath[f.Path] = list; order.Add(f.Path); }
                list.Add(f);
            }
            Dictionary<string, Severity> maxOf = new Dictionary<string, Severity>();
            foreach (string p in order)
            {
                Severity m = Severity.Info;
                foreach (Finding f in byPath[p]) if (f.Severity > m) m = f.Severity;
                maxOf[p] = m;
            }
            order.Sort(delegate(string a, string b)
            {
                int c = ((int)maxOf[b]).CompareTo((int)maxOf[a]);
                return c != 0 ? c : string.CompareOrdinal(a, b);
            });

            int infoOnly = 0;
            int printed = 0;
            foreach (string p in order)
            {
                if (maxOf[p] == Severity.Info && !showInfo) { infoOnly++; continue; }
                if (printed >= 80) { sb.AppendLine("（ほかにも指摘のあるファイルがあります。多すぎるので省略しました）"); break; }
                printed++;
                sb.AppendLine("[" + Label(maxOf[p]) + "] " + p);
                List<Finding> list = byPath[p];
                list.Sort(delegate(Finding a, Finding b)
                {
                    int c = ((int)b.Severity).CompareTo((int)a.Severity);
                    return c != 0 ? c : a.Line.CompareTo(b.Line);
                });
                foreach (Finding f in list)
                {
                    if (f.Severity == Severity.Info && !showInfo) continue;
                    string where = f.Line > 0 ? f.Line + " 行目: " : "";
                    sb.AppendLine("   - (" + Label(f.Severity) + ") " + where + f.Message);
                    if (!string.IsNullOrEmpty(f.Excerpt)) sb.AppendLine("       > " + f.Excerpt);
                }
            }
            if (printed == 0 && r.Error == null) sb.AppendLine("指摘はありません。");
            if (infoOnly > 0) sb.AppendLine("（このほか、参考情報だけのファイルが " + infoOnly + " 個あります）");

            if (r.Hosts.Count > 0)
            {
                sb.AppendLine(new string('-', 64));
                sb.AppendLine("スクリプトに書かれているアドレス: " + string.Join(", ", r.Hosts.ToArray()));
            }
            sb.AppendLine(new string('-', 64));
            sb.AppendLine("※ この検査はコードを動かさずに、書き方の形だけを見ています。指摘が出ても、作者に悪意があるとは限りません。");
            sb.AppendLine("   逆に、巧妙に隠されたものは見逃すことがあり、");
            sb.AppendLine("   問題なしと出ても安全の保証にはなりません。DLL は中身を読めないので、配布元の信頼が頼りです。");
            return sb.ToString();
        }
    }
}
