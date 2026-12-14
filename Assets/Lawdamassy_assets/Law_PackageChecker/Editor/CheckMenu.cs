// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Lawdamassyしょっぷ

using System;
using System.IO;
using System.Reflection;
using UnityEditor;
using UnityEngine;

namespace Lawdamassy.PackageCheck
{
    /// メニュー。英語の名前で登録しておき、Unity の表示が日本語のときは日本語の名前に付け替える。
    [InitializeOnLoad]
    internal static class CheckMenu
    {
        internal const string CheckEn = "LawTool/Check Package…";
        internal const string CheckJa = "LawTool/パッケージを検査…";
        internal const string GateEn = "LawTool/Check Before Import";
        internal const string GateJa = "LawTool/インポートの前に自動で検査";
        const int Priority = 100;
        const string LastDirKey = "Lawdamassy.PackageCheck.LastDir";

        static bool japanese;

        static CheckMenu()
        {
            EditorApplication.delayCall += Rename;
        }

        [MenuItem(CheckEn, false, Priority)]
        static void CheckFromMenu()
        {
            string file = EditorUtility.OpenFilePanelWithFilters(Tx.T("検査するパッケージを選ぶ"), SessionState.GetString(LastDirKey, string.Empty), new[] { Tx.T("パッケージ・zip"), "unitypackage,zip", Tx.T("すべて"), "*" });
            if (string.IsNullOrEmpty(file)) return;
            SessionState.SetString(LastDirKey, Path.GetDirectoryName(file));
            ImportGate.Check(file);
        }

        [MenuItem(GateEn, false, Priority + 1)]
        static void FlipGate()
        {
            ImportGate.On = !ImportGate.On;
            Mark();
        }

        [MenuItem(GateEn, true)]
        static bool FlipGateShown()
        {
            Mark();
            return true;
        }

        static void Mark()
        {
            Menu.SetChecked(japanese ? GateJa : GateEn, ImportGate.On);
        }

        /// Unity が持っている、メニューを足したり外したりする機能を使う。使えなかったときは、英語の名前のまま動く。
        static void Rename()
        {
            if (japanese || Tx.English) return;
            try
            {
                const BindingFlags any = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
                var add = typeof(Menu).GetMethod("AddMenuItem", any);
                var remove = typeof(Menu).GetMethod("RemoveMenuItem", any);
                if (add == null || remove == null) return;
                Func<bool> always = () => true;
                Func<bool> gateShown = FlipGateShown;
                add.Invoke(null, new object[] { CheckJa, string.Empty, false, Priority, (Action)CheckFromMenu, always });
                add.Invoke(null, new object[] { GateJa, string.Empty, ImportGate.On, Priority + 1, (Action)FlipGate, gateShown });
                remove.Invoke(null, new object[] { CheckEn });
                remove.Invoke(null, new object[] { GateEn });
                japanese = true;
                var update = typeof(EditorUtility).GetMethod("Internal_UpdateAllMenus", any);
                if (update != null) update.Invoke(null, null);
                Mark();
            }
            catch (Exception ex)
            {
                Debug.LogException(ex);
            }
        }
    }
}
