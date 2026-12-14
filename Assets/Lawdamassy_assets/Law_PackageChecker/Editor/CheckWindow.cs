// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Lawdamassyしょっぷ

using System.Collections.Generic;
using System.Text;
using Lawdamassy.PackageScan;
using UnityEditor;
using UnityEngine;

namespace Lawdamassy.PackageCheck
{
    /// 検査の結果を見せる画面。どのファイルのどの行かを並べる。
    /// インポートのときは、進むかどうかを聞く（Ask）。メニューからは、結果を見せるだけ（Report）。
    internal sealed class CheckWindow : EditorWindow
    {
        const float Pad = 18f;
        const float Width = 600f;
        const float MaxList = 300f;
        const float MinList = 72f;
        const float ChipW = 46f;
        const int MaxFindings = 60;
        const float HoldSeconds = 1.5f;

        sealed class Row
        {
            public bool head;
            public Severity level;
            public string text;
            public string where;
            public string excerpt;
            public float textHeight;
            public float height;
        }

        ScanReport report;
        string package;
        Severity level;
        bool review;
        bool answered;
        bool answer;
        bool copied;
        Vector2 scroll;
        readonly List<Row> rows = new List<Row>();
        float content;
        int hidden;
        int others;
        readonly HashSet<string> stopped = new HashSet<string>();
        bool auto;

        /// インポートのとき。true なら続ける（Unity のインポート画面に戻る）。出すのは、止める対象の指摘だけ。
        public static bool Ask(ScanReport report, string package, Severity level)
        {
            var w = Open(report, package, level, false);
            return w.answered && w.answer;
        }

        /// メニューの「パッケージを検査…」。インポートはせずに、「注意」以上の指摘を全部見せる。
        public static void Report(ScanReport report, string package, Severity level)
        {
            Open(report, package, level, true);
        }

        static CheckWindow Open(ScanReport report, string package, Severity level, bool review)
        {
            var w = CreateInstance<CheckWindow>();
            w.titleContent = new GUIContent(Tx.T("パッケージの検査"));
            w.report = report;
            w.package = Clean(package);
            w.level = level;
            w.review = review;
            float h;
            try
            {
                w.Build();
                h = w.Measure();
            }
            catch (System.Exception)
            {
                // 画面を組み立てられなかったときは、作りかけのウィンドウを残さない
                DestroyImmediate(w);
                throw;
            }
            var main = EditorGUIUtility.GetMainWindowPosition();
            var rect = new Rect(main.center.x - Width * 0.5f, main.center.y - h * 0.5f, Width, h);
            w.minSize = w.maxSize = rect.size;
            w.position = rect;
            w.ShowModalUtility();
            return w;
        }

        bool Danger { get { return level >= Severity.Danger; } }

        /// 中身を読めなかったとき。判定そのものができていないので、ふつうの「要確認」とは文を変える。
        bool Unread { get { return !Danger && report.Error != null; } }

        /// インポートのときの「お知らせ」。名前で決めた場所を消す処理があるので、その場所を見せる。止める形ではない。
        bool Note { get { return !review && level == Severity.Caution && report.Error == null; } }

        /// 検査だけをして、止める理由が見つからなかったとき。
        bool Quiet { get { return review && level < Severity.Warning && report.Error == null; } }

        /// インポートのときに出すのは、止める対象の指摘と、同じファイルの「自動で動く作り」の指摘（止める理由の一部なので）。
        bool Shown(Finding f)
        {
            if (review) return f.Severity >= Severity.Caution;
            if (GatePolicy.Shows(f, auto)) return true;
            return f.Severity >= Severity.Warning && f.RuleId == "combo-auto-run" && stopped.Contains(f.Path ?? string.Empty);
        }

        /// 日本語の文の中の空白（「A から Z」など）で行が早く折り返されないよう、折り返さない空白に置き換える。
        /// 英語の文（空白で折り返す必要がある）には手を付けない。
        static string Unbroken(string s)
        {
            if (string.IsNullOrEmpty(s) || s.IndexOf(' ') < 0) return s;
            var sb = new StringBuilder(s);
            for (int i = 1; i < sb.Length - 1; i++)
                if (sb[i] == ' ' && (sb[i - 1] >= 0x3000 || sb[i + 1] >= 0x3000)) sb[i] = (char)0xA0;
            return sb.ToString();
        }

        /// パッケージの中の名前やコードをそのまま出すので、表示を乱す文字（制御文字、文字の向きを変える文字）を置き換える。
        static string Clean(string s)
        {
            if (string.IsNullOrEmpty(s)) return string.Empty;
            StringBuilder sb = null;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                bool bad = c < 0x20 || c == 0x7F || (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069) || c == 0xFEFF;
                if (!bad)
                {
                    if (sb != null) sb.Append(c);
                    continue;
                }
                if (sb == null) sb = new StringBuilder(s, 0, i, s.Length);
                sb.Append(c == '\t' ? ' ' : '?');
            }
            return sb == null ? s : sb.ToString();
        }

        float ListWidth { get { return Width - Pad * 2f; } }

        float TextWidth { get { return ListWidth - 12f - ChipW - 8f - 16f; } }

        void Build()
        {
            rows.Clear();
            stopped.Clear();
            auto = GatePolicy.HasAuto(report);
            if (!review)
                foreach (var f in report.Findings)
                    if (GatePolicy.Counts(f)) stopped.Add(f.Path ?? string.Empty);
            int listed = 0;
            var order = new List<string>();
            var byPath = new Dictionary<string, List<Finding>>();
            foreach (var f in report.Findings)
            {
                if (!Shown(f)) continue;
                if (f.Severity >= Severity.Warning) listed++;
                string path = f.Path ?? string.Empty;
                List<Finding> list;
                if (!byPath.TryGetValue(path, out list))
                {
                    list = new List<Finding>();
                    byPath[path] = list;
                    order.Add(path);
                }
                list.Add(f);
            }
            int serious = 0;
            foreach (var f in report.Findings) if (f.Severity >= Severity.Warning) serious++;
            others = review ? 0 : serious - listed;
            var top = new Dictionary<string, Severity>();
            foreach (var p in order)
            {
                var max = Severity.Info;
                foreach (var f in byPath[p]) if (f.Severity > max) max = f.Severity;
                top[p] = max;
            }
            order.Sort((a, b) =>
            {
                int c = ((int)top[b]).CompareTo((int)top[a]);
                return c != 0 ? c : string.CompareOrdinal(a, b);
            });

            int shown = 0;
            hidden = 0;
            foreach (var p in order)
            {
                var list = byPath[p];
                list.Sort((a, b) =>
                {
                    int c = ((int)b.Severity).CompareTo((int)a.Severity);
                    // 「自動で動く作り」の指摘は「上の処理が…」と書いてあるので、同じ重さの中ではいちばん下に置く
                    if (c == 0) c = (a.RuleId == "combo-auto-run" ? 1 : 0).CompareTo(b.RuleId == "combo-auto-run" ? 1 : 0);
                    if (c == 0) c = a.Line.CompareTo(b.Line);
                    // 同じ重さ・同じ行なら、検査が出した順のまま（「上の処理が…」という文の向きを保つ）
                    return c != 0 ? c : report.Findings.IndexOf(a).CompareTo(report.Findings.IndexOf(b));
                });
                bool headed = false;
                foreach (var f in list)
                {
                    if (shown >= MaxFindings)
                    {
                        hidden++;
                        continue;
                    }
                    if (!headed)
                    {
                        rows.Add(new Row { head = true, text = Clean(p), height = rows.Count == 0 ? 24f : 30f });
                        headed = true;
                    }
                    var row = new Row
                    {
                        level = f.Severity,
                        text = Unbroken(Clean(f.Message)),
                        excerpt = string.IsNullOrEmpty(f.Excerpt) ? null : Clean(f.Excerpt).Trim(),
                        where = f.Line > 0 ? Tx.F("{0} 行目", f.Line) : null,
                    };
                    row.textHeight = Ui.Body.CalcHeight(new GUIContent(row.text), TextWidth);
                    row.height = row.textHeight + (row.excerpt != null ? 22f : 0f) + 10f;
                    rows.Add(row);
                    shown++;
                }
            }
            if (report.Error != null)
            {
                var row = new Row { level = Severity.Warning, text = Unbroken(Tx.T("検査できませんでした：") + Clean(report.Error)) };
                row.textHeight = Ui.Body.CalcHeight(new GUIContent(row.text), TextWidth);
                row.height = row.textHeight + 10f;
                rows.Add(row);
            }
            if (rows.Count == 0) rows.Add(new Row { head = true, text = Tx.T("指摘はありません"), height = 24f });

            content = 8f;
            foreach (var row in rows) content += row.height;
            content += 4f;
        }

        string Headline
        {
            get
            {
                if (Quiet) return report.HasCode ? Tx.T("止める理由になる形は見つかりませんでした") : Tx.T("コードは入っていません");
                if (Danger) return review ? Tx.T("被害につながる形の処理があります") : Tx.T("ファイルをまとめて消せる形の処理があります");
                if (Note) return Tx.T("名前で決めた場所を消す処理があります");
                return Unread ? Tx.T("中身を検査できませんでした") : Tx.T("確認が必要な処理があります");
            }
        }

        string Advice
        {
            get
            {
                string s;
                if (Quiet)
                    s = report.HasCode
                        ? Tx.T("この検査はコードを動かさずに、書き方の形だけを見ています。巧妙に隠されたものや DLL の中身は見逃すことがあり、安全の保証にはなりません。")
                        : Tx.T("スクリプトも DLL も実行ファイルも入っていないので、インポートしただけで動くものはありません。");
                else if (Danger)
                    s = review
                        ? Tx.T("この検査はコードの形だけを見ていて、作者に悪意があるとは限りません。ただ、ファイルをまとめて消す、外から受け取ったコードを動かす、PC の深い部分を書き換える、といったことができる形です。配布元と中身を確かめられないなら、インポートしないでください。")
                        : Tx.T("この検査はコードの形だけを見ていて、作者に悪意があるとは限りません。ただ、PC のファイルやフォルダをまとめて消したり、壊したりできる形です。配布元と中身を確かめられないなら、インポートしないでください。");
                else if (Unread)
                    s = Tx.T("このパッケージは中身を読めなかったので、問題があるかどうかを判定できていません。配布元を信頼できる場合だけ進めてください。");
                else if (Note)
                    s = Tx.T("悪意があるとは限らず、誤検知のこともあります（ツールが自分の古いファイルや作業用のフォルダを片づけているだけ、ということもよくあります）。このパッケージには、下の場所を名前で決めて消す処理と、ボタンを押さなくても動く作りが入っています。自分のデータや、ほかの作者のフォルダが含まれていないかを確かめてから進めてください。");
                else
                    s = review
                        ? Tx.T("悪意があるとは限りません（ブラウザを開く、ほかのツールを呼ぶ、といった処理でも出ます）。配布元を信頼できるなら、そのまま使って構いません。")
                        : Tx.T("悪意があるとは限らず、誤検知のこともあります。ただ、下の指摘は、この検査では安全かどうかを判定しきれていません（何を呼び出すのかを読み取れない書き方、自動で動くコマンドの起動、広い範囲やプロジェクトの外を名前で決めて消す処理、一部しか読めなかったファイル、検査やプロジェクトの土台を置き換える行き先など）。配布元を信頼できるなら、そのまま進めて構いません。");
                return Unbroken(s);
            }
        }

        string Counts
        {
            get { return Tx.F("スクリプト {0} 個（インポートするだけで動くもの {1} 個）・DLL {2} 個・実行ファイル {3} 個", report.ScriptCount, report.AutoRunScriptCount, report.DllCount, report.ExecutableCount); }
        }

        string Footnote
        {
            get
            {
                var parts = new List<string>();
                if (hidden > 0) parts.Add(Tx.F("ほかに {0} 件あります。", hidden));
                if (others > 0) parts.Add(Tx.F("消す形以外の指摘（{0} 件）は、ここには出していません。", others));
                parts.Add(Tx.T("「結果をコピー」で全部を文章にできます。"));
                return string.Join(" ", parts.ToArray());
            }
        }

        float ListHeight { get { return Mathf.Clamp(content, MinList, MaxList); } }

        float Measure()
        {
            float h = Pad + 24f + 6f + 18f + 4f + 16f + 10f;
            h += Ui.Body.CalcHeight(new GUIContent(Advice), Width - Pad * 2f) + 12f;
            h += ListHeight + 8f;
            h += 16f + 10f;
            h += 30f + Pad;
            return h;
        }

        void OnEnable()
        {
            wantsMouseMove = true;
            Ui.CancelHold();
        }

        void OnLostFocus()
        {
            // 長押しの途中でほかのウィンドウに移ったら、押していない扱いに戻す（離したことを受け取れないまま進まないように）
            Ui.CancelHold();
        }

        void OnGUI()
        {
            if (report == null)
            {
                // 再コンパイルをまたいで残ったときは、中身が無いので閉じる
                Close();
                return;
            }
            var e = Event.current;
            Ui.Fill(new Rect(0f, 0f, position.width, position.height), Ui.Canvas);
            float w = position.width - Pad * 2f;
            float y = Pad;
            var tone = Danger ? Ui.Alert : Ui.Notice;

            float hx = Quiet ? 0f : 28f;
            if (!Quiet) Ui.Icon(new Rect(Pad, y + 2f, 20f, 20f), EditorGUIUtility.FindTexture(Danger ? "console.erroricon.sml" : Note ? "console.infoicon.sml" : "console.warnicon.sml"));
            Ui.Text(new Rect(Pad + hx, y, w - hx, 24f), Headline, Ui.Head, Ui.Ink);
            y += 30f;

            Ui.Text(new Rect(Pad, y, w, 18f), package, Ui.Title, Ui.Ink);
            y += 22f;
            Ui.Text(new Rect(Pad, y, w, 16f), Counts, Ui.Caption, Ui.Muted);
            y += 26f;

            string advice = Advice;
            float ah = Ui.Body.CalcHeight(new GUIContent(advice), w);
            Ui.Text(new Rect(Pad, y, w, ah), advice, Ui.Body, Ui.Ink);
            y += ah + 12f;

            var list = new Rect(Pad, y, w, ListHeight);
            Ui.CardBack(list);
            var inner = new Rect(0f, 0f, list.width - 14f, Mathf.Max(list.height, content));
            scroll = GUI.BeginScrollView(list, scroll, inner, false, false, GUIStyle.none, GUIStyle.none);
            float ry = 8f;
            foreach (var row in rows)
            {
                DrawRow(new Rect(12f, ry, inner.width - 14f, row.height), row);
                ry += row.height;
            }
            GUI.EndScrollView();
            scroll.y = Ui.ScrollBar(list, scroll.y, content);
            if (e.type == EventType.ScrollWheel && list.Contains(e.mousePosition))
            {
                scroll.y = Mathf.Clamp(scroll.y + e.delta.y * 18f, 0f, Mathf.Max(0f, content - list.height));
                e.Use();
                Repaint();
            }
            y = list.yMax + 8f;

            Ui.Text(new Rect(Pad, y, w, 16f), Footnote, Ui.Caption, Ui.Muted);

            float by = position.height - Pad - 30f;
            float right = position.width - Pad;
            if (review)
            {
                if (Ui.Button(new Rect(right - 130f, by, 130f, 30f), Tx.T("閉じる"), true)) Finish(false);
            }
            else if (Danger)
            {
                if (Ui.Button(new Rect(right - 140f, by, 140f, 30f), Tx.T("インポートしない"), true)) Finish(false);
                // 押しまちがいで進まないよう、長押しにする（押している間だけ色が伸び、離すと最初からになる）
                var risk = new Rect(right - 140f - 10f - 230f, by, 230f, 30f);
                bool holding;
                if (Ui.Hold(risk, Tx.T("確かめたので進む（長押し）"), Tx.T("そのまま押し続けてください"), HoldSeconds, tone, out holding)) Finish(true);
                if (holding) Repaint();
            }
            else
            {
                // 中身を読めなかったときは、判定できていないので「インポートしない」を目立たせる
                if (Ui.Button(new Rect(right - 170f, by, 170f, 30f), Tx.T("インポート画面に進む"), !Unread)) Finish(true);
                if (Ui.Button(new Rect(right - 170f - 10f - 140f, by, 140f, 30f), Tx.T("インポートしない"), Unread)) Finish(false);
            }
            if (Ui.Button(new Rect(Pad, by, 110f, 30f), copied ? Tx.T("コピーしました") : Tx.T("結果をコピー"), false))
            {
                EditorGUIUtility.systemCopyBuffer = PackageScanner.Format(report, true);
                copied = true;
            }

            if (e.type == EventType.KeyDown && e.keyCode == KeyCode.Escape) Finish(false);
            if (e.type == EventType.MouseMove) Repaint();
        }

        void DrawRow(Rect r, Row row)
        {
            if (row.head)
            {
                Ui.Text(new Rect(r.x, r.yMax - 20f, r.width, 16f), row.text, Ui.Caption, Ui.Muted);
                return;
            }
            var tone = row.level >= Severity.Danger ? Ui.Alert : row.level >= Severity.Warning ? Ui.Notice : Ui.Calm;
            Ui.Chip(new Rect(r.x, r.y + 1f, ChipW, 16f), tone, Tx.T(PackageScanner.Label(row.level)));
            float x = r.x + ChipW + 8f;
            float tw = r.xMax - x;
            Ui.Text(new Rect(x, r.y, tw, row.textHeight), row.text, Ui.Body, Ui.Ink);
            if (row.excerpt == null) return;
            var code = new Rect(x, r.y + row.textHeight + 3f, tw, 18f);
            Ui.Rounded(code, Ui.Fade(Ui.Ink, 0.06f), 4f);
            string line = row.where != null ? row.where + "   " + row.excerpt : row.excerpt;
            Ui.Text(new Rect(code.x + 6f, code.y + 1f, code.width - 12f, 16f), line, Ui.Caption, Ui.Muted);
            Ui.Hint(code, line);
        }

        void Finish(bool value)
        {
            answered = true;
            answer = value;
            Close();
            GUIUtility.ExitGUI();
        }
    }
}
