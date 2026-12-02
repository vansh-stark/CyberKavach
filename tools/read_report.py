from pathlib import Path
from pypdf import PdfReader
import sys

sys.stdout.reconfigure(encoding="utf-8")
source = Path(r"C:\Users\bansa\Desktop\Major1\Major mid Report.pdf")
reader = PdfReader(source)
print(f"PDF: {len(reader.pages)} pages")
for i in [16, 17, 18, 19, 25, 28]:
    print(f"PAGE {i+1}\n{reader.pages[i].extract_text()}")
