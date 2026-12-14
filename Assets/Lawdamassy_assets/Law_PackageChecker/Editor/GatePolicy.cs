// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Lawdamassyしょっぷ

using System;
using System.Collections.Generic;
using Lawdamassy.PackageScan;

namespace Lawdamassy.PackageCheck
{
    /// インポートのときに止める対象を決める。Unity には依存しない（工場のテストからも同じコードを使う）。
    ///
    /// 止めるのは「ファイルやフォルダをまとめて消す・壊す形」だけ。それを隠されると見分けられない書き方、
    /// 自動で動くコマンドの起動、検査の土台を置き換える行き先、一部しか検査できなかったときは、止めずに聞く。
    /// 消す相手を名前で決めてある削除は、相手の場所を知らせる（下の Target）。
    /// そのほかの外部プログラムの起動や通信などの指摘は、ふつうの道具にもよくあるので、インポートのときには出さない（メニューの検査では全部見せる）。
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
            "combo-shell-auto",      // コマンドプロンプトや PowerShell を起動する形で、自動で動く（命令の書き方を変えられると読み切れないので聞く）
            "combo-outside-auto",    // プロジェクトの外の場所を扱い、中身ごと消せる形で、自動で動く（一覧しなくても、場所を直接指して消せるので聞く）
            "self-overwrite",        // この検査自身のファイルを置き換える（検査を差し替えられると、あとのパッケージを見分けられないので聞く）
            "project-config",        // プロジェクトが使うパッケージの一覧を置き換える（外から取ってくるパッケージを足せるので聞く）
        };

        /// 中身を一部しか検査できなかったことを表す指摘。重さに関係なく、インポートのときは聞く
        /// （読めなかった部分に消す形があっても見分けられないため。黙って通さない）。
        public static readonly string[] Partial =
        {
            "too-big",               // 大きすぎて、途中までしか読んでいない
            "timeout",               // 時間がかかりすぎて、一部の確認を省いた
            "unreadable-code",       // コードのファイルを読めなかった
        };

        /// 消す相手を名前で決めてある削除。パッケージに「ボタンを押さなくても動く作り」があるときだけ、インポートの前に相手の場所を知らせる。
        /// 「一覧して中身ごと消す」形でなくても、相手を1つずつ名前で書き並べれば同じことができるため。
        /// ツールが自分の古いファイルを片づけているだけのことも多いので、ふつうは止めずに知らせるだけ（Caution）。
        /// 相手がプロジェクトのフォルダ全体やプロジェクトの外のとき、相手が多いときは聞く（Warning）。
        public const string Target = "target-delete";
        public const string TargetWide = "target-delete-wide";
        public const int ManyTargets = 8;

        static readonly HashSet<string> set = new HashSet<string>(Family, StringComparer.Ordinal);
        static readonly HashSet<string> partial = new HashSet<string>(Partial, StringComparer.Ordinal);

        public static bool Counts(Finding f)
        {
            if (f == null || f.RuleId == null) return false;
            if (partial.Contains(f.RuleId)) return true;
            return f.Severity >= Severity.Warning && set.Contains(f.RuleId);
        }

        /// 消す相手を名前で決めてある削除の指摘か。
        public static bool Noted(Finding f)
        {
            return f != null && (f.RuleId == Target || f.RuleId == TargetWide);
        }

        /// パッケージの中に、ボタンを押さなくても動く作り（インポートの直後、シーンを開いたとき、アップロードの前など）があるか。
        /// 削除を別のファイルに分けて置かれても見落とさないよう、ファイルごとではなくパッケージ全体で見る。
        public static bool HasAuto(ScanReport report)
        {
            if (report == null) return false;
            foreach (Finding f in report.Findings)
                if (f.RuleId == "auto-run" || f.RuleId == "later-run" || f.RuleId == "bin-autorun") return true;
            return false;
        }

        /// インポートのときの画面に出す指摘か。
        public static bool Shows(Finding f, bool hasAuto)
        {
            return Counts(f) || (hasAuto && Noted(f));
        }

        /// インポートのときの判定。Info なら何も出さずに通す。Caution は知らせる。Warning は聞く。Danger は止める。
        /// 中身を読み取れなかったときは、判定できていないので Warning（聞く）にする。黙って通さない。
        public static Severity Level(ScanReport report)
        {
            if (report == null) return Severity.Warning;
            Severity max = Severity.Info;
            int noted = 0;
            bool wide = false;
            foreach (Finding f in report.Findings)
            {
                if (Noted(f))
                {
                    noted++;
                    if (f.RuleId == TargetWide) wide = true;
                }
                if (!Counts(f)) continue;
                Severity s = f.Severity < Severity.Warning ? Severity.Warning : f.Severity;
                if (s > max) max = s;
            }
            if (report.Error != null && max < Severity.Warning) max = Severity.Warning;
            if (noted > 0 && HasAuto(report))
            {
                Severity s = wide || noted >= ManyTargets ? Severity.Warning : Severity.Caution;
                if (s > max) max = s;
            }
            return max;
        }

        /// 止める対象ではない指摘のうち、「要確認」以上の数（画面の注記に使う）。
        public static int OtherCount(ScanReport report)
        {
            int n = 0;
            if (report == null) return n;
            bool auto = HasAuto(report);
            foreach (Finding f in report.Findings)
                if (f.Severity >= Severity.Warning && !Shows(f, auto)) n++;
            return n;
        }
    }
}
