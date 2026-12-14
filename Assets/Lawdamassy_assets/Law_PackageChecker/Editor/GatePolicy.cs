// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Lawdamassyしょっぷ

using System;
using System.Collections.Generic;
using Lawdamassy.PackageScan;

namespace Lawdamassy.PackageCheck
{
    /// インポートのときに止める対象を決める。Unity には依存しない（工場のテストからも同じコードを使う）。
    ///
    /// 止めるのは「ファイルやフォルダをまとめて消す・壊す形」と、それを隠されると見分けられない書き方だけ。外部プログラムの起動や通信などの指摘は、
    /// ふつうの道具にもよくあるので、インポートのときには出さない（メニューの検査では全部見せる）。
    public static class GatePolicy
    {
        /// 止める対象の指摘の名前（PackageScanCore.cs が付ける RuleId）。
        public static readonly string[] Family =
        {
            "combo-drive-wipe",      // 全ドライブを調べる + まとめて消す
            "combo-home-wipe",       // ユーザーフォルダを一覧して中身ごと消す + 自動で動く
            "combo-shell-destroy",   // まとめて消すコマンド + それを実行できる手段
            "combo-raw-disk-write",  // ディスクを丸ごと開いて書き込む
            "combo-boot-tamper",     // 起動に使う領域を書き換える・消す
            "bin-destroy",           // DLL や EXE の中の、まとめて消すコマンドの文字列
            "blind-reflect",         // 何を呼ぶのかを読めない書き方で、自動で動く（消す形を隠されると見分けられないので聞く）
        };

        static readonly HashSet<string> set = new HashSet<string>(Family, StringComparer.Ordinal);

        public static bool Counts(Finding f)
        {
            return f != null && f.Severity >= Severity.Warning && f.RuleId != null && set.Contains(f.RuleId);
        }

        /// インポートのときの判定。Info なら何も出さずに通す。Warning は聞く。Danger は止める。
        /// 中身を読み取れなかったときは、判定できていないので Warning（聞く）にする。黙って通さない。
        public static Severity Level(ScanReport report)
        {
            if (report == null) return Severity.Warning;
            Severity max = Severity.Info;
            foreach (Finding f in report.Findings)
                if (Counts(f) && f.Severity > max) max = f.Severity;
            if (report.Error != null && max < Severity.Warning) max = Severity.Warning;
            return max;
        }

        /// 止める対象ではない指摘のうち、「要確認」以上の数（画面の注記に使う）。
        public static int OtherCount(ScanReport report)
        {
            int n = 0;
            if (report == null) return n;
            foreach (Finding f in report.Findings)
                if (f.Severity >= Severity.Warning && !Counts(f)) n++;
            return n;
        }
    }
}
