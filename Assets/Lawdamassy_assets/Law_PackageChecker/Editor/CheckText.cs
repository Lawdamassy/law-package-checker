// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Lawdamassyしょっぷ

using System;
using System.Collections.Generic;
using System.Reflection;
using UnityEditor;
using UnityEngine;

namespace Lawdamassy.PackageCheck
{
    /// 画面の文。日本語で書き、Unity の表示言語が日本語でないときは英語にする。
    /// 検査の指摘の文（PackageScanRules.txt の message）は日本語だけ。
    internal static class Tx
    {
        static Dictionary<string, string> en;
        static int language = -1;

        public static bool English
        {
            get
            {
                if (language < 0) language = EditorLanguage() == SystemLanguage.Japanese ? 0 : 1;
                return language == 1;
            }
        }

        /// テスト用。null で自動に戻す。
        internal static void Force(bool? english)
        {
            language = english == null ? -1 : english.Value ? 1 : 0;
        }

        public static string T(string ja)
        {
            if (!English) return ja;
            string hit;
            return Table.TryGetValue(ja, out hit) ? hit : ja;
        }

        public static string F(string ja, params object[] args)
        {
            return string.Format(T(ja), args);
        }

        internal static bool Has(string ja)
        {
            return Table.ContainsKey(ja);
        }

        public static SystemLanguage EditorLanguage()
        {
            try
            {
                const BindingFlags any = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
                var db = typeof(EditorWindow).Assembly.GetType("UnityEditor.LocalizationDatabase");
                var current = db == null ? null : db.GetProperty("currentEditorLanguage", any);
                var enabled = db == null ? null : db.GetProperty("enableEditorLocalization", any);
                if (current == null) return SystemLanguage.English;
                if (enabled != null && !(bool)enabled.GetValue(null, null)) return SystemLanguage.English;
                return (SystemLanguage)current.GetValue(null, null);
            }
            catch (Exception)
            {
                return SystemLanguage.English;
            }
        }

        static Dictionary<string, string> Table
        {
            get
            {
                if (en != null) return en;
                var d = new Dictionary<string, string>(StringComparer.Ordinal);
                // 画面の見出しと説明
                d["パッケージの検査"] = "Package check";
                d["パッケージを検査しています"] = "Checking the package";
                d["検査するパッケージを選ぶ"] = "Choose a package to check";
                d["パッケージ・zip"] = "Packages and zips";
                d["すべて"] = "All files";
                d["被害につながる形の処理があります"] = "Code that could cause damage was found";
                d["ファイルをまとめて消せる形の処理があります"] = "Code that could delete files in bulk was found";
                d["確認が必要な処理があります"] = "Some code needs your review";
                d["中身を検査できませんでした"] = "Could not check the contents";
                d["止める理由になる形は見つかりませんでした"] = "Nothing that calls for stopping was found";
                d["コードは入っていません"] = "This package contains no code";
                d["指摘はありません"] = "Nothing to report";
                d["この検査はコードを動かさずに、書き方の形だけを見ています。巧妙に隠されたものや DLL の中身は見逃すことがあり、安全の保証にはなりません。"] = "This check reads the code without running it and only looks at its shape. It can miss things that are cleverly hidden or inside DLLs, so it is not a guarantee of safety.";
                d["スクリプトも DLL も実行ファイルも入っていないので、インポートしただけで動くものはありません。"] = "There are no scripts, DLLs or executables, so nothing runs just by importing it.";
                d["この検査はコードの形だけを見ていて、作者に悪意があるとは限りません。ただ、ファイルをまとめて消す、外から受け取ったコードを動かす、PC の深い部分を書き換える、といったことができる形です。配布元と中身を確かめられないなら、インポートしないでください。"] = "This check only looks at the shape of the code, so the author is not necessarily malicious. Still, this code is able to delete files in bulk, run code received from outside, or rewrite deep parts of the PC. If you cannot verify the source and the contents, do not import it.";
                d["この検査はコードの形だけを見ていて、作者に悪意があるとは限りません。ただ、PC のファイルやフォルダをまとめて消したり、壊したりできる形です。配布元と中身を確かめられないなら、インポートしないでください。"] = "This check only looks at the shape of the code, so the author is not necessarily malicious. Still, this code is able to delete or destroy files and folders on the PC in bulk. If you cannot verify the source and the contents, do not import it.";
                d["悪意があるとは限りません（ブラウザを開く、ほかのツールを呼ぶ、といった処理でも出ます）。配布元を信頼できるなら、そのまま使って構いません。"] = "This is not necessarily malicious (opening a browser or calling another tool also shows up here). If you trust the source, you can use it as it is.";
                d["何を呼び出すのかを読み取れない書き方か、DLL の中の機能の名前だけが見つかりました。ファイルをまとめて消す形かどうかを、この検査では判定できていません。配布元を信頼できるなら、そのまま進めて構いません。"] = "The code calls something the check cannot read, or only the names of functions inside a DLL were found. The check could not tell whether this deletes files in bulk. If you trust the source, you can proceed.";
                d["このパッケージは中身を読めなかったので、問題があるかどうかを判定できていません。配布元を信頼できる場合だけ進めてください。"] = "The contents of this package could not be read, so the check could not tell whether there is a problem. Proceed only if you trust the source.";
                d["スクリプト {0} 個（インポートするだけで動くもの {1} 個）・DLL {2} 個・実行ファイル {3} 個"] = "Scripts: {0} (run just by importing: {1}) · DLLs: {2} · Executables: {3}";
                d["ほかに {0} 件あります。"] = "{0} more.";
                d["消す形以外の指摘（{0} 件）は、ここには出していません。"] = "Other findings ({0}) are not listed here.";
                d["「結果をコピー」で全部を文章にできます。"] = "\"Copy result\" gives you everything as text.";
                d["{0} 行目"] = "Line {0}";
                d["検査できませんでした："] = "Could not check: ";
                // 判定の名前（検査コードが返す日本語を、そのまま鍵にする）
                d["警告"] = "Alert";
                d["要確認"] = "Review";
                d["注意"] = "Note";
                d["情報"] = "Info";
                // ボタン
                d["閉じる"] = "Close";
                d["インポートしない"] = "Don't import";
                d["インポート画面に進む"] = "Go to import window";
                d["確かめたので進む…"] = "I have checked it, proceed…";
                d["もう一度押すと進みます"] = "Press again to proceed";
                d["結果をコピー"] = "Copy result";
                d["コピーしました"] = "Copied";
                // コンソールに出す文
                d["Package Checker: 「{0}」のインポートを止めました（検査の判定：{1}）"] = "Package Checker: Stopped importing \"{0}\" (check result: {1})";
                d["Package Checker: 「{0}」は検査で「警告」と出ましたが、確認のうえで続けました"] = "Package Checker: \"{0}\" was rated Alert by the check, but you chose to proceed";
                d["Package Checker: 「{0}」は中身を検査できませんでしたが、確認のうえで続けました"] = "Package Checker: The contents of \"{0}\" could not be checked, but you chose to proceed";
                d["Package Checker: この Unity ではインポート画面を見つけられないため、インポートの前の自動の検査はできません。メニューの「パッケージを検査…」は使えます"] = "Package Checker: The import window could not be found in this Unity, so packages cannot be checked automatically before import. \"Check Package…\" in the menu still works";
                d["Package Checker: 「{0}」は確認の画面を出せなかったため、インポートを止めました。メニューの「インポートの前に自動で検査」を切ると、検査なしで入れられます"] = "Package Checker: Stopped importing \"{0}\" because the confirmation window could not be shown. Turn off \"Check Before Import\" in the menu to import without the check";
                d["Unity のインポート画面から、中身の一覧を読み取れませんでした"] = "Could not read the list of contents from Unity's import window";
                d["{0} 個のファイルは、中身を読み取れませんでした"] = "The contents of {0} file(s) could not be read";
                en = d;
                return en;
            }
        }
    }
}
