// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Lawdamassyしょっぷ

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using Lawdamassy.PackageScan;
using UnityEditor;
using UnityEngine;

namespace Lawdamassy.PackageCheck
{
    /// unitypackage のインポート画面が開いたところで、中のコードを読む。中のコードは実行しない。
    /// ファイルやフォルダをまとめて消せる形（GatePolicy）があったときだけ、確認の画面を出して止める。
    /// 検査は書き方の形しか見ていない。画面の文は「形」の説明にとどめ、作者の意図を決めつける言い方はしない。
    [InitializeOnLoad]
    internal static class ImportGate
    {
        const BindingFlags Any = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        const string OnKey = "Lawdamassy.PackageCheck.GateOn";
        const string BlindKey = "Lawdamassy.PackageCheck.BlindWarned";
        const string OffKey = "Lawdamassy.PackageCheck.OffTold";
        const string RestKey = "Lawdamassy.PackageCheck.RestTold";
        const string RulesName = "PackageScanRules.txt";

        /// 検査の決まり（PackageScanRules.txt）の指紋。決まりを差し替えられたまま検査しないために照合する。
        /// 決まりのファイルを変えたら、PackageScanner.RulesFingerprint の値に書き換える。
        const string RulesSha256 = "845b1ca74eddab18ccb63e97f0a2bfe7146143cc0ae9d041a34c2b1a96982eb9";

        static readonly Dictionary<string, ScanReport> cache = new Dictionary<string, ScanReport>();
        /// インポート画面（の番号）ごとの、最後に検査した中身の印。
        static readonly Dictionary<int, string> seen = new Dictionary<int, string>();
        static Type importWindowType;
        static PropertyInfo otherGuard;
        static bool otherGuardLooked;
        static double nextWatch;

        static ImportGate()
        {
            LocateRules();
            EditorApplication.update -= Watch;
            EditorApplication.update += Watch;
        }

        /// インポートの前の自動の検査。メニューで切り替える。PC ごとの設定。
        public static bool On
        {
            get { return EditorPrefs.GetBool(OnKey, true); }
            set { EditorPrefs.SetBool(OnKey, value); }
        }

        // ---- 検査の決まり（PackageScanRules.txt）の場所 ----

        /// 検査の決まりは、検査コードと同じフォルダに置いてある。その場所を検査コードに伝える。
        /// 見つからないときは検査が「検査できませんでした」を返すので、黙って通ることはない。
        internal static void LocateRules()
        {
            PackageScanner.RulesHash = RulesSha256;
            string now = PackageScanner.RulesFile;
            if (!string.IsNullOrEmpty(now) && File.Exists(now)) return;

            // 1. このファイルと同じフォルダ（コンパイルしたときの場所）
            string beside = Beside();
            if (beside != null && File.Exists(beside))
            {
                PackageScanner.RulesFile = beside;
                return;
            }
            // 2. パッケージとして入っているときの、実際の場所
            try
            {
                var info = UnityEditor.PackageManager.PackageInfo.FindForAssembly(typeof(ImportGate).Assembly);
                if (info != null)
                {
                    string inPackage = Path.Combine(Path.Combine(info.resolvedPath, "Editor"), RulesName);
                    if (File.Exists(inPackage))
                    {
                        PackageScanner.RulesFile = inPackage;
                        return;
                    }
                }
            }
            catch (Exception)
            {
            }
            // 3. フォルダごと移されていたときは、検査コードのとなりにあるものを探す（別の場所の同名ファイルは使わない）
            try
            {
                foreach (string guid in AssetDatabase.FindAssets(Path.GetFileNameWithoutExtension(RulesName)))
                {
                    string path = AssetDatabase.GUIDToAssetPath(guid);
                    if (!string.Equals(Path.GetFileName(path), RulesName, StringComparison.OrdinalIgnoreCase)) continue;
                    string full = Physical(path);
                    if (full == null) continue;
                    string dir = Path.GetDirectoryName(full);
                    if (!File.Exists(Path.Combine(dir, "ImportGate.cs")) || !File.Exists(Path.Combine(dir, "PackageScanCore.cs"))) continue;
                    PackageScanner.RulesFile = full;
                    return;
                }
            }
            catch (Exception)
            {
                // 起動直後でアセットの一覧をまだ引けないことがある。次の検査の前にもう一度探す
            }
            if (string.IsNullOrEmpty(now)) PackageScanner.RulesFile = beside;
        }

        /// この検査自身が入っている場所と、そのファイルの GUID を検査コードに伝える。
        /// そこを置き換えるパッケージ（検査のコードや決まりを差し替えられる）を、インポートの前に指摘するため。
        static void Protect()
        {
            try
            {
                string file = PackageScanner.RulesFile;
                if (string.IsNullOrEmpty(file) || !File.Exists(file)) return;
                string dir = Path.GetDirectoryName(Path.GetFullPath(file));
                string asset = null;
                var info = UnityEditor.PackageManager.PackageInfo.FindForAssembly(typeof(ImportGate).Assembly);
                if (info != null)
                {
                    string inside = Path.GetFullPath(info.resolvedPath);
                    if (dir.StartsWith(inside, StringComparison.OrdinalIgnoreCase)) asset = info.assetPath + dir.Substring(inside.Length).Replace('\\', '/');
                }
                if (asset == null)
                {
                    string project = Path.GetDirectoryName(Path.GetFullPath(Application.dataPath));
                    if (!dir.StartsWith(project + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return;
                    asset = dir.Substring(project.Length + 1).Replace('\\', '/');
                }
                var guids = new List<string>();
                string folder = AssetDatabase.AssetPathToGUID(asset);
                if (!string.IsNullOrEmpty(folder)) guids.Add(folder.ToLowerInvariant());
                foreach (string f in Directory.GetFiles(dir))
                {
                    if (f.EndsWith(".meta", StringComparison.OrdinalIgnoreCase)) continue;
                    string guid = AssetDatabase.AssetPathToGUID(asset + "/" + Path.GetFileName(f));
                    if (!string.IsNullOrEmpty(guid)) guids.Add(guid.ToLowerInvariant());
                }
                PackageScanner.OwnPaths = new[] { asset };
                PackageScanner.OwnGuids = guids.ToArray();
            }
            catch (Exception)
            {
                // 場所を引けなかったときは、この指摘だけが出ない。検査そのものは続ける
            }
        }

        static string Physical(string assetPath)
        {
            try
            {
                if (assetPath.StartsWith("Packages/", StringComparison.Ordinal))
                {
                    var info = UnityEditor.PackageManager.PackageInfo.FindForAssetPath(assetPath);
                    if (info == null) return null;
                    return Path.GetFullPath(info.resolvedPath + assetPath.Substring(info.assetPath.Length));
                }
                return Path.GetFullPath(assetPath);
            }
            catch (Exception)
            {
                return null;
            }
        }

        static string Beside([System.Runtime.CompilerServices.CallerFilePath] string here = "")
        {
            try
            {
                return Path.Combine(Path.GetDirectoryName(Path.GetFullPath(here)), RulesName);
            }
            catch (Exception)
            {
                return null;
            }
        }

        // ---- ファイルを選んで検査する（メニューから） ----

        public static ScanReport Scan(string file)
        {
            string key = file;
            try
            {
                var info = new FileInfo(file);
                key = info.FullName + "|" + info.Length + "|" + info.LastWriteTimeUtc.Ticks;
            }
            catch (Exception)
            {
            }
            ScanReport hit;
            if (cache.TryGetValue(key, out hit)) return hit;

            ScanReport report;
            try
            {
                LocateRules();
                Protect();
                EditorUtility.DisplayProgressBar(Tx.T("パッケージを検査しています"), Path.GetFileName(file), 0.5f);
                report = PackageScanner.Scan(file);
            }
            finally
            {
                EditorUtility.ClearProgressBar();
            }
            if (cache.Count >= 32) cache.Clear();
            cache[key] = report;
            return report;
        }

        /// インポートはせずに、検査だけをして結果を全部見せる。自動の検査を切っていても使える。
        public static void Check(string file)
        {
            var report = Scan(file);
            // 検査できなかったときは、「止める理由は見つからなかった」とは言えない
            var level = report.Error != null && report.Verdict < Severity.Warning ? Severity.Warning : report.Verdict;
            CheckWindow.Report(report, Title(file), level);
        }

        internal static string Title(string packageName)
        {
            if (string.IsNullOrEmpty(packageName)) return string.Empty;
            string name = packageName.Replace('\\', '/');
            int slash = name.LastIndexOf('/');
            if (slash >= 0) name = name.Substring(slash + 1);
            if (name.EndsWith(".unitypackage", StringComparison.OrdinalIgnoreCase)) name = name.Substring(0, name.Length - ".unitypackage".Length);
            return name;
        }

        // ---- インポートのとき（ダブルクリック、ドラッグ、Unity のメニュー）は、Unity のインポート画面が開いたところで検査する ----

        /// LawHierarchy に同じ検査（こちらより広く聞く）が入っていて有効なら、画面が2回出ないようにこちらは休む。
        static bool OtherGuardOn()
        {
            if (!otherGuardLooked)
            {
                otherGuardLooked = true;
                try
                {
                    foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
                    {
                        if (asm.GetName().Name != "Law.Hierarchy.Editor") continue;
                        var t = asm.GetType("Law.Hierarchy.ShelfGuard");
                        otherGuard = t == null ? null : t.GetProperty("Enabled", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
                        break;
                    }
                }
                catch (Exception)
                {
                    otherGuard = null;
                }
            }
            if (otherGuard == null) return false;
            try
            {
                return (bool)otherGuard.GetValue(null, null);
            }
            catch (Exception)
            {
                return false;
            }
        }

        static void Watch()
        {
            double now = EditorApplication.timeSinceStartup;
            if (now < nextWatch) return;
            nextWatch = now + 0.1;

            if (importWindowType == null) importWindowType = typeof(EditorWindow).Assembly.GetType("UnityEditor.PackageImport");
            if (importWindowType == null)
            {
                // Unity の作りが変わってインポート画面を見つけられない。黙って素通りにせず、1回だけ知らせる
                if (On && !SessionState.GetBool(BlindKey, false))
                {
                    SessionState.SetBool(BlindKey, true);
                    Debug.LogWarning(Tx.T("Package Checker: この Unity ではインポート画面を見つけられないため、インポートの前の自動の検査はできません。メニューの「パッケージを検査…」は使えます"));
                }
                nextWatch = now + 5.0;
                return;
            }
            var all = Resources.FindObjectsOfTypeAll(importWindowType);
            if (all.Length == 0)
            {
                if (seen.Count > 0) seen.Clear();
                return;
            }
            // まだ検査していない中身のインポート画面を1つ探す（古い画面が残っていても、新しい画面を見落とさない）。
            // Unity は同じ画面を使い回して次のパッケージを出すことがあるので、画面そのものではなく、
            // 画面が持っている中身（パッケージの名前と一覧）が入れ替わったかどうかで見分ける
            EditorWindow window = null;
            string mark = null;
            foreach (var o in all)
            {
                var w = o as EditorWindow;
                if (w == null) continue;
                string m = Mark(w);
                string old;
                if (seen.TryGetValue(w.GetInstanceID(), out old) && old == m) continue;
                window = w;
                mark = m;
                break;
            }
            if (window == null) return;
            // 再コンパイルの直後は、確認の画面を描く部品がまだ使えない。使えるようになるまで待つ
            try
            {
                if (EditorStyles.label == null) return;
            }
            catch (Exception)
            {
                return;
            }
            if (seen.Count > 64) seen.Clear();
            seen[window.GetInstanceID()] = mark;
            // 検査をしないで通すときは、黙って通さずにコンソールで知らせる（設定を書き換えられて切られていても気づけるように）
            if (!On)
            {
                Tell(OffKey, "Package Checker: インポートの前の自動の検査は切ってあります。LawTool のメニューで戻せます");
                return;
            }
            if (OtherGuardOn())
            {
                Tell(RestKey, "Package Checker: Law Hierarchy の検査が有効なので、こちらの自動の検査は休んでいます");
                return;
            }

            string name = string.Empty;
            ScanReport report;
            try
            {
                var field = importWindowType.GetField("m_PackageName", Any);
                name = Title(field == null ? null : field.GetValue(window) as string);
                if (name.Length == 0) name = "unitypackage";
                report = Read(window, name);
            }
            catch (Exception ex)
            {
                // 読み取りに失敗しても素通りにはしない。「検査できなかった」として確認を求める
                Debug.LogException(ex);
                report = new ScanReport { Source = name, Error = ex.GetType().Name + ": " + ex.Message };
            }

            // Caution は「名前で決めた場所を消す処理がある」のお知らせ。止める形ではないが、消える場所を見せてから進んでもらう
            var level = GatePolicy.Level(report);
            if (level < Severity.Caution) return;

            bool go;
            try
            {
                go = CheckWindow.Ask(report, name, level);
                if (!go) Debug.LogWarning(Tx.F("Package Checker: 「{0}」のインポートを止めました（検査の判定：{1}）", name, Tx.T(PackageScanner.Label(level))));
                else if (level >= Severity.Danger) Debug.LogWarning(Tx.F("Package Checker: 「{0}」は検査で「警告」と出ましたが、確認のうえで続けました", name));
                else if (report.Error != null) Debug.LogWarning(Tx.F("Package Checker: 「{0}」は中身を検査できませんでしたが、確認のうえで続けました", name));
            }
            catch (ExitGUIException)
            {
                throw;
            }
            catch (Exception ex)
            {
                // 確認の画面を出せなかった。判定を伝えられないまま進めないよう、止める側に倒す
                Debug.LogException(ex);
                go = false;
                Debug.LogWarning(Tx.F("Package Checker: 「{0}」は確認の画面を出せなかったため、インポートを止めました。メニューの「インポートの前に自動で検査」を切ると、検査なしで入れられます", name));
            }
            if (go || window == null) return;
            try
            {
                window.Close();
            }
            catch (Exception)
            {
                // 閉じられなかったときも、インポート画面を残さない
                UnityEngine.Object.DestroyImmediate(window);
            }
        }

        /// Unity を開いている間に1回だけ、コンソールで知らせる。
        static void Tell(string key, string message)
        {
            if (SessionState.GetBool(key, false)) return;
            SessionState.SetBool(key, true);
            Debug.LogWarning(Tx.T(message));
        }

        /// インポート画面がいま持っている中身の印。次のパッケージに入れ替わると、この印が変わる。
        static string Mark(EditorWindow window)
        {
            try
            {
                var nameField = importWindowType.GetField("m_PackageName", Any);
                var itemsField = importWindowType.GetField("m_ImportPackageItems", Any);
                string name = nameField == null ? null : nameField.GetValue(window) as string;
                var items = itemsField == null ? null : itemsField.GetValue(window) as Array;
                if (items == null) return name + "|-";
                object first = items.Length > 0 ? items.GetValue(0) : null;
                string folder = first == null ? null : Field(first.GetType(), first, "sourceFolder") as string;
                return name + "|" + items.Length + "|" + System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(items) + "|" + folder;
            }
            catch (Exception)
            {
                return "?";
            }
        }

        /// Unity のインポート画面が持っている一覧から、展開済みのファイルを読んで検査する。
        /// Unity の作りが変わって読めなかったときは、Error を入れて返す（黙って通さない）。
        static ScanReport Read(EditorWindow window, string name)
        {
            var itemsField = importWindowType.GetField("m_ImportPackageItems", Any);
            var items = itemsField == null ? null : itemsField.GetValue(window) as Array;
            if (items == null || items.Length == 0)
                return new ScanReport { Source = name, Error = Tx.T("Unity のインポート画面から、中身の一覧を読み取れませんでした") };

            LocateRules();
            Protect();
            var own = PackageScanner.OwnGuids;
            var replaced = new List<string>();
            var list = new List<KeyValuePair<string, string>>();
            int unread = 0;
            foreach (var item in items)
            {
                if (item == null) { unread++; continue; }
                var t = item.GetType();
                string dest = Field(t, item, "destinationAssetPath") as string;
                string exported = Field(t, item, "exportedAssetPath") as string;
                string source = Field(t, item, "sourceFolder") as string;
                object isFolder = Field(t, item, "isFolder");
                string path = !string.IsNullOrEmpty(dest) ? dest : exported;
                if (string.IsNullOrEmpty(path) || !(isFolder is bool)) { unread++; continue; }
                // GUID がこの検査自身のファイルと同じなら、行き先の名前がどう書かれていても、そのファイルが置き換わる
                string guid = Field(t, item, "guid") as string;
                if (own != null && !string.IsNullOrEmpty(guid) && Array.IndexOf(own, guid.ToLowerInvariant()) >= 0) replaced.Add(path);
                string asset = null;
                if (!(bool)isFolder)
                {
                    asset = string.IsNullOrEmpty(source) ? null : Path.Combine(source, "asset");
                    if (asset == null || !File.Exists(asset)) { unread++; asset = null; }
                }
                list.Add(new KeyValuePair<string, string>(path, asset));
            }

            ScanReport report;
            try
            {
                EditorUtility.DisplayProgressBar(Tx.T("パッケージを検査しています"), name, 0.5f);
                report = PackageScanner.ScanFiles(name, list);
            }
            finally
            {
                EditorUtility.ClearProgressBar();
            }
            foreach (string path in replaced) PackageScanner.MarkSelf(report, path.Replace('\\', '/'));
            if (unread > 0 && report.Error == null)
                report.Error = Tx.F("{0} 個のファイルは、中身を読み取れませんでした", unread);
            return report;
        }

        static object Field(Type t, object item, string name)
        {
            var f = t.GetField(name, Any);
            return f == null ? null : f.GetValue(item);
        }
    }
}
