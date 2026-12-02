from docx import Document
import sys

docx_path = r"C:\Users\Mohmmed Aarif\.cline\data\sessions\session_1796222926132_r3mko\user-attachments\754f6918-f8a2-42ae-94f7-33989dbb9751-PhishGuard_AI_Software_Requirements_Specification_v1.1.docx"
doc = Document(docx_path)

print("=== PARAGRAPHS ===")
for i, para in enumerate(doc.paragraphs):
    if para.text.strip():
        print(f"[{i}] {para.text}")

print("\n=== TABLES ===")
for t_idx, table in enumerate(doc.tables):
    print(f"\n--- Table {t_idx} ---")
    for row in table.rows:
        cells = [cell.text.strip() for cell in row.cells]
        print(" | ".join(cells))
