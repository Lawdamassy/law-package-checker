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
        const string RulesName = "PackageScanRules.txt";

        static readonly Dictionary<string, ScanReport> cache = new Dictionary<string, ScanReport>();
        static readonly List<EditorWindow> seen = new List<EditorWindow>();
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
            // まだ見ていないインポート画面を1つ探す（古い画面が残っていても、新しい画面を見落とさない）
            EditorWindow window = null;
            foreach (var o in all)
            {
                var w = o as EditorWindow;
                if (w == null || seen.Contains(w)) continue;
                window = w;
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
            seen.RemoveAll(w => w == null);
            seen.Add(window);
            if (!On || OtherGuardOn()) return;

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

            var level = GatePolicy.Level(report);
            if (level < Severity.Warning) return;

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

        /// Unity のインポート画面が持っている一覧から、展開済みのファイルを読んで検査する。
        /// Unity の作りが変わって読めなかったときは、Error を入れて返す（黙って通さない）。
        static ScanReport Read(EditorWindow window, string name)
        {
            var itemsField = importWindowType.GetField("m_ImportPackageItems", Any);
            var items = itemsField == null ? null : itemsField.GetValue(window) as Array;
            if (items == null || items.Length == 0)
                return new ScanReport { Source = name, Error = Tx.T("Unity のインポート画面から、中身の一覧を読み取れませんでした") };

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
                LocateRules();
                EditorUtility.DisplayProgressBar(Tx.T("パッケージを検査しています"), name, 0.5f);
                report = PackageScanner.ScanFiles(name, list);
            }
            finally
            {
                EditorUtility.ClearProgressBar();
            }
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
