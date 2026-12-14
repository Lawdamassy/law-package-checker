# Law Package Checker

unitypackage をインポートする前に、中のコードを読んで調べる Unity エディタ拡張です。
中のコードは実行しません。

インポートしただけで PC のフォルダの中身をまとめて消すパッケージへの備えとして作りました。

- バージョン: 1.0.0
- 対応: Unity 2022.3
- ライセンス: MIT

どんな技術で、どんな対策をしているかは、[しくみと対策（やさしい説明）](HOW_IT_WORKS.md) にまとめてあります。

## できること

### インポートの前に自動で検査

unitypackage をダブルクリックやドラッグ、Unity のメニューから入れようとすると、Unity のインポート画面が開いたところで中身を読みます。
ファイルやフォルダをまとめて消したり壊したりできる形が見つかったときだけ、確認の画面を出して止めます。
見つからなければ何も出しません。

### 選んだパッケージを検査

メニューの「LawTool」から「パッケージを検査…」を選び、unitypackage か zip を選ぶと、インポートせずに検査します。
どのファイルのどの行に何があるかを全部見せます。

自動の検査は、メニューの「LawTool」にある「インポートの前に自動で検査」で、オンとオフを切り替えられます。最初はオンです。

## 入れ方

このリポジトリの `Assets/Lawdamassy_assets/Law_PackageChecker` フォルダを、Unity プロジェクトの同じ場所に置きます。設定は要りません。
外すときは、このフォルダを削除します。

インポートするだけで入る unitypackage は、BOOTH の [Lawdamassyしょっぷ](https://lawdamassy.booth.pm/) で配布する予定です（準備中）。

## 知っておいてほしいこと

- この検査はコードを動かさずに、書き方の形だけを見ています。指摘が出ても、作者に悪意があるとは限りません。
- 逆に、何も出なくても安全の保証にはなりません。巧妙に隠されたものや、DLL の中身は見逃すことがあります。ウイルス対策ソフトの代わりにはなりません。
- インポートのときに止めるのは、まとめて消す形や壊す形だけです。外部プログラムの起動や通信などの指摘は、ふつうの道具にもよくあるので、「パッケージを検査…」のほうでだけ見せます。
- ほかのツールが、Unity のインポート画面を出さずにインポートする場合は止められません。
- すでにインポートしてしまったものを取り除く機能はありません。
- 大事なデータは、PC とは別の場所にバックアップを取っておいてください。

## 中身

| ファイル | 役目 |
| --- | --- |
| `Editor/PackageScanCore.cs` | 検査の本体。UnityEngine / UnityEditor に依存しません |
| `Editor/PackageScanRules.txt` | 何を「形」として見るかの一覧（正規表現と名前）。実行されるコードはありません |
| `Editor/GatePolicy.cs` | インポートのときに止める範囲 |
| `Editor/ImportGate.cs` | Unity のインポート画面が開いたところで検査する部分 |
| `Editor/CheckWindow.cs` ほか | 画面、メニュー、文言 |

## English

Law Package Checker reads the code inside a unitypackage before it is imported. Nothing inside the package is executed.

1. Check before import.
   When you import a unitypackage (double-click, drag and drop, or Unity's menu), the package is checked as soon as Unity's import window opens. A confirmation window appears only when the code is able to delete or destroy files and folders in bulk.
2. Check a package you choose.
   "Check Package…" in the LawTool menu checks a unitypackage or zip without importing it, and lists every finding.

"Check Before Import" in the LawTool menu turns the automatic check on and off.

To install from this repository, copy `Assets/Lawdamassy_assets/Law_PackageChecker` into the same location in your Unity project (Unity 2022.3). To remove it, delete that folder.

The check only looks at the shape of the code. A finding does not mean the author is malicious, and a clean result is not a guarantee of safety. The descriptions of findings are in Japanese.

## ライセンス / License

MIT License. [LICENSE](LICENSE) を見てください。

Copyright (c) 2026 Lawdamassyしょっぷ
