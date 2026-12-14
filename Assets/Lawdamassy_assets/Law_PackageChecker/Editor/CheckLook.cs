// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Lawdamassyしょっぷ

using UnityEditor;
using UnityEngine;

namespace Lawdamassy.PackageCheck
{
    /// 確認の画面を描く部品。色は Unity のダーク / ライトに合わせる。
    internal static class Ui
    {
        public static bool Dark { get { return EditorGUIUtility.isProSkin; } }

        public static Color Canvas { get { return Dark ? (Color)new Color32(30, 31, 34, 255) : new Color32(238, 240, 243, 255); } }
        public static Color Card { get { return Dark ? (Color)new Color32(42, 44, 48, 255) : new Color32(255, 255, 255, 255); } }
        public static Color CardEdge { get { return Dark ? new Color(1f, 1f, 1f, 0.06f) : new Color(0f, 0f, 0f, 0.08f); } }
        public static Color Ink { get { return Dark ? (Color)new Color32(224, 224, 224, 255) : new Color32(31, 31, 31, 255); } }
        public static Color Muted { get { return Dark ? (Color)new Color32(154, 160, 166, 255) : new Color32(95, 99, 104, 255); } }
        public static readonly Color Accent = new Color32(123, 108, 246, 255);
        public static Color Alert { get { return Dark ? (Color)new Color32(255, 138, 128, 255) : new Color32(217, 71, 61, 255); } }
        public static Color Notice { get { return Dark ? (Color)new Color32(255, 213, 138, 255) : new Color32(192, 138, 30, 255); } }
        public static Color Calm { get { return Dark ? (Color)new Color32(156, 200, 255, 255) : new Color32(63, 127, 217, 255); } }

        static GUIStyle head, title, body, bodyLine, caption, button, badge;

        static GUIStyle White(GUIStyle from)
        {
            var s = new GUIStyle(from) { richText = false, padding = new RectOffset(0, 0, 0, 0), margin = new RectOffset(0, 0, 0, 0) };
            // 色は描くときに GUI.contentColor で付けるので、元の色は白にそろえる
            s.normal.textColor = s.hover.textColor = s.active.textColor = s.focused.textColor = Color.white;
            s.onNormal.textColor = s.onHover.textColor = s.onActive.textColor = s.onFocused.textColor = Color.white;
            return s;
        }

        public static GUIStyle Head { get { return head ?? (head = new GUIStyle(White(EditorStyles.label)) { fontSize = 15, fontStyle = FontStyle.Bold, alignment = TextAnchor.MiddleLeft, clipping = TextClipping.Clip }); } }
        public static GUIStyle Title { get { return title ?? (title = new GUIStyle(White(EditorStyles.label)) { fontSize = 12, fontStyle = FontStyle.Bold, clipping = TextClipping.Clip }); } }
        public static GUIStyle Body { get { return body ?? (body = new GUIStyle(White(EditorStyles.label)) { fontSize = 12, wordWrap = true, clipping = TextClipping.Overflow }); } }
        public static GUIStyle BodyLine { get { return bodyLine ?? (bodyLine = new GUIStyle(White(EditorStyles.label)) { fontSize = 12, alignment = TextAnchor.MiddleLeft, clipping = TextClipping.Clip }); } }
        public static GUIStyle Caption { get { return caption ?? (caption = new GUIStyle(White(EditorStyles.miniLabel)) { fontSize = 10, clipping = TextClipping.Clip }); } }
        public static GUIStyle ButtonText { get { return button ?? (button = new GUIStyle(White(EditorStyles.label)) { fontSize = 12, fontStyle = FontStyle.Bold, alignment = TextAnchor.MiddleCenter, clipping = TextClipping.Clip }); } }
        public static GUIStyle Badge { get { return badge ?? (badge = new GUIStyle(White(EditorStyles.miniBoldLabel)) { fontSize = 9, alignment = TextAnchor.MiddleCenter, clipping = TextClipping.Clip }); } }

        static bool Painting { get { return Event.current.type == EventType.Repaint; } }

        public static Color Fade(Color c, float alpha)
        {
            c.a *= alpha;
            return c;
        }

        public static Color ContrastInk(Color bg)
        {
            float lum = 0.2126f * bg.r + 0.7152f * bg.g + 0.0722f * bg.b;
            return lum > 0.6f ? new Color(0.08f, 0.08f, 0.08f, 1f) : Color.white;
        }

        public static void Fill(Rect r, Color c)
        {
            if (Painting && c.a > 0f) EditorGUI.DrawRect(r, c);
        }

        public static void Rounded(Rect r, Color c, float radius)
        {
            if (Painting && c.a > 0f) GUI.DrawTexture(r, Texture2D.whiteTexture, ScaleMode.StretchToFill, true, 0f, c, 0f, radius);
        }

        public static void Frame(Rect r, Color c, float radius, float width)
        {
            if (Painting && c.a > 0f) GUI.DrawTexture(r, Texture2D.whiteTexture, ScaleMode.StretchToFill, true, 0f, c, width, radius);
        }

        public static void Icon(Rect r, Texture t)
        {
            if (t != null && Painting) GUI.DrawTexture(r, t, ScaleMode.ScaleToFit, true);
        }

        public static void Text(Rect r, string s, GUIStyle style, Color c)
        {
            if (!Painting) return;
            var keep = GUI.contentColor;
            GUI.contentColor = c;
            GUI.Label(r, s, style);
            GUI.contentColor = keep;
        }

        static readonly GUIContent hint = new GUIContent();

        /// マウスを載せたときに、全文を出す。
        public static void Hint(Rect r, string tip)
        {
            var e = Event.current;
            if (e == null || !r.Contains(e.mousePosition)) return;
            hint.text = string.Empty;
            hint.tooltip = tip;
            GUI.Label(r, hint, GUIStyle.none);
        }

        public static void CardBack(Rect r)
        {
            Rounded(r, Card, 8f);
            Frame(r, CardEdge, 8f, 1f);
        }

        static Color ChipInk(Color c)
        {
            float h, s, v;
            Color.RGBToHSV(c, out h, out s, out v);
            if (Dark) return Color.HSVToRGB(h, Mathf.Min(s, 0.45f), Mathf.Max(v, 0.88f));
            return Color.HSVToRGB(h, Mathf.Clamp(s + 0.25f, 0f, 0.75f), Mathf.Min(v, 0.5f));
        }

        public static void Chip(Rect r, Color c, string text)
        {
            Rounded(r, Fade(c, 0.10f), r.height * 0.5f);
            Frame(r, Fade(c, 0.45f), r.height * 0.5f, 1f);
            Text(r, text, Badge, ChipInk(c));
        }

        public static bool Clicked(Rect r)
        {
            var e = Event.current;
            if (e.type != EventType.MouseDown || e.button != 0 || !r.Contains(e.mousePosition)) return false;
            e.Use();
            GUIUtility.keyboardControl = 0;
            return true;
        }

        public static bool Button(Rect r, string label, bool primary)
        {
            bool hot = r.Contains(Event.current.mousePosition);
            var bg = primary ? Accent : Fade(Ink, hot ? 0.12f : 0.07f);
            if (primary && hot) bg = Color.Lerp(bg, Color.white, 0.1f);
            Rounded(r, bg, 6f);
            Text(r, label, ButtonText, primary ? ContrastInk(Accent) : Ink);
            if (hot) EditorGUIUtility.AddCursorRect(r, MouseCursor.Link);
            return Clicked(r);
        }

        static readonly int HoldHash = "LawPackageCheckHold".GetHashCode();
        static readonly System.Diagnostics.Stopwatch holdClock = new System.Diagnostics.Stopwatch();

        /// 長押しをやめた扱いにする（画面を開いた直後や、ほかのウィンドウに移ったとき）。
        public static void CancelHold()
        {
            holdClock.Reset();
        }

        /// 長押しのボタン。押している間だけ色が左から伸び、seconds 秒たったら true を返す。
        /// 途中で離すか、ボタンの外へ出ると、最初からになる。押している間は holding が true（描き直しを続けるために使う）。
        public static bool Hold(Rect r, string label, string holdingLabel, float seconds, Color tone, out bool holding)
        {
            int id = GUIUtility.GetControlID(HoldHash, FocusType.Passive);
            var e = Event.current;
            bool inside = r.Contains(e.mousePosition);
            switch (e.GetTypeForControl(id))
            {
                case EventType.MouseDown:
                    if (e.button != 0 || !inside) break;
                    GUIUtility.hotControl = id;
                    GUIUtility.keyboardControl = 0;
                    holdClock.Reset();
                    holdClock.Start();
                    e.Use();
                    break;
                case EventType.MouseDrag:
                    if (GUIUtility.hotControl != id) break;
                    // ボタンの外へ出たら最初から。戻ってきたら数え直す
                    if (!inside) holdClock.Reset();
                    else if (!holdClock.IsRunning) holdClock.Start();
                    e.Use();
                    break;
                case EventType.MouseUp:
                    if (GUIUtility.hotControl != id) break;
                    GUIUtility.hotControl = 0;
                    holdClock.Reset();
                    e.Use();
                    break;
            }
            holding = GUIUtility.hotControl == id && holdClock.IsRunning;
            float t = holding ? Mathf.Clamp01((float)holdClock.Elapsed.TotalSeconds / Mathf.Max(0.1f, seconds)) : 0f;
            Rounded(r, Fade(Ink, inside || holding ? 0.12f : 0.07f), 6f);
            if (t > 0f) Rounded(new Rect(r.x, r.y, Mathf.Max(12f, r.width * t), r.height), Fade(tone, 0.40f), 6f);
            if (holding) Frame(r, tone, 6f, 1f);
            Text(r, holding ? holdingLabel : label, ButtonText, Ink);
            if (inside) EditorGUIUtility.AddCursorRect(r, MouseCursor.Link);
            if (!holding || t < 1f) return false;
            GUIUtility.hotControl = 0;
            holdClock.Reset();
            return true;
        }

        static readonly int ScrollHash = "LawPackageCheckScroll".GetHashCode();
        static float grab;

        /// 細いスクロールバー。新しい位置を返す。
        public static float ScrollBar(Rect area, float value, float content)
        {
            float most = Mathf.Max(0f, content - area.height);
            int id = GUIUtility.GetControlID(ScrollHash, FocusType.Passive);
            if (most <= 0.5f) return 0f;
            value = Mathf.Clamp(value, 0f, most);
            var e = Event.current;
            float thumbH = Mathf.Max(28f, area.height * area.height / content);
            float travel = area.height - thumbH;
            var track = new Rect(area.xMax - 10f, area.y, 10f, area.height);
            var thumb = new Rect(track.x + 3f, area.y + travel * (value / most), 4f, thumbH);
            bool hot = track.Contains(e.mousePosition) || GUIUtility.hotControl == id;
            switch (e.GetTypeForControl(id))
            {
                case EventType.MouseDown:
                    if (e.button != 0 || !track.Contains(e.mousePosition)) break;
                    if (!thumb.Contains(e.mousePosition))
                    {
                        float aim = Mathf.Clamp01((e.mousePosition.y - area.y - thumbH * 0.5f) / Mathf.Max(1f, travel));
                        value = aim * most;
                        thumb.y = area.y + travel * aim;
                    }
                    grab = e.mousePosition.y - thumb.y;
                    GUIUtility.hotControl = id;
                    e.Use();
                    break;
                case EventType.MouseDrag:
                    if (GUIUtility.hotControl != id) break;
                    value = Mathf.Clamp01((e.mousePosition.y - grab - area.y) / Mathf.Max(1f, travel)) * most;
                    e.Use();
                    break;
                case EventType.MouseUp:
                    if (GUIUtility.hotControl != id) break;
                    GUIUtility.hotControl = 0;
                    e.Use();
                    break;
            }
            if (hot) thumb = new Rect(thumb.x - 1f, thumb.y, 6f, thumb.height);
            Rounded(thumb, Fade(Ink, hot ? 0.45f : 0.25f), thumb.width * 0.5f);
            return value;
        }
    }
}
