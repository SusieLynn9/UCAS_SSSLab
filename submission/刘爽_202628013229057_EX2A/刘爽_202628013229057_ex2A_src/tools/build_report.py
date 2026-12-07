#!/usr/bin/env python3
"""把 docs/report.md 转成适合打印的 HTML，供 Chrome 导出 PDF。"""

import os
import sys

import markdown

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MD = os.path.join(ROOT, "docs", "report.md")
HTML = os.path.join(ROOT, "docs", "report.html")

CSS = r"""
@page {
  size: A4;
  margin: 18mm 16mm 18mm 16mm;
}
html { -webkit-print-color-adjust: exact; }
body {
  font-family: "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", sans-serif;
  font-size: 10.5pt;
  line-height: 1.75;
  color: #1f2328;
  max-width: 100%;
  margin: 0;
}
h1 {
  font-size: 22pt;
  text-align: center;
  margin: 48mm 0 8mm 0;
  letter-spacing: 1px;
}
h2 {
  font-size: 15pt;
  border-bottom: 1.5px solid #d0d7de;
  padding-bottom: 3px;
  margin-top: 26px;
  page-break-after: avoid;
}
h3 {
  font-size: 12.5pt;
  margin-top: 20px;
  page-break-after: avoid;
}
h4 {
  font-size: 11pt;
  margin-top: 14px;
  page-break-after: avoid;
}
p { margin: 7px 0; text-align: justify; }
ul, ol { margin: 6px 0 6px 0; padding-left: 24px; }
li { margin: 3px 0; }
code {
  font-family: "SF Mono", Menlo, Consolas, monospace;
  font-size: 9pt;
  background: #f2f4f7;
  padding: 1px 4px;
  border-radius: 3px;
}
pre {
  background: #f6f8fa;
  border: 1px solid #d8dee4;
  border-radius: 5px;
  padding: 10px 12px;
  overflow-x: auto;
  page-break-inside: avoid;
  line-height: 1.35;
}
pre code {
  background: none;
  padding: 0;
  font-size: 8.6pt;
}
table {
  border-collapse: collapse;
  width: 100%;
  margin: 10px 0;
  font-size: 9.3pt;
  page-break-inside: avoid;
}
th, td {
  border: 1px solid #c9d1d9;
  padding: 5px 7px;
  text-align: left;
  vertical-align: top;
}
th { background: #eef2f6; font-weight: 600; }
tr:nth-child(even) td { background: #fafbfc; }
blockquote {
  border-left: 4px solid #c9d1d9;
  color: #57606a;
  margin: 10px 0;
  padding: 2px 14px;
  background: #fafbfc;
}
hr { border: none; border-top: 1px solid #d8dee4; margin: 20px 0; }
a { color: #0969da; text-decoration: none; word-break: break-all; }
img { max-width: 100%; }
.page-break { page-break-before: always; }
"""


def main():
    with open(MD, encoding="utf-8") as f:
        text = f.read()

    body = markdown.markdown(
        text,
        extensions=["fenced_code", "tables", "sane_lists", "nl2br"],
        output_format="html5",
    )

    # 每个一级章节前分页（目录之后）
    body = body.replace("<h2>1 实验概述</h2>", '<h2 class="page-break">1 实验概述</h2>')
    body = body.replace("<h2>3 基础案例", '<h2 class="page-break">3 基础案例')
    body = body.replace("<h2>4 附加题", '<h2 class="page-break">4 附加题')
    body = body.replace("<h2>5 附加题二", '<h2 class="page-break">5 附加题二')
    body = body.replace("<h2>附录 A", '<h2 class="page-break">附录 A')

    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>实验二（2A）ROP 与栈溢出利用实验报告</title>
<style>{CSS}</style>
</head>
<body>
{body}
</body>
</html>
"""

    with open(HTML, "w", encoding="utf-8") as f:
        f.write(html)
    print("写入", HTML)


if __name__ == "__main__":
    main()
