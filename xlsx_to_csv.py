"""Convert Data.xlsx (cols: ID, Name, National ID / Passport, Mobile) into the CSV Supabase imports.
   python3 tools/xlsx_to_csv.py Data.xlsx   ->  employees_import.csv   (pip install openpyxl)"""
import sys, csv, openpyxl
ws = openpyxl.load_workbook(sys.argv[1], data_only=True).active
clean = lambda v: '' if v is None or str(v).strip().upper() in ('#N/A','N/A') else str(v).replace('\xa0',' ').strip()
seen=set()
with open('employees_import.csv','w',newline='',encoding='utf-8') as f:
    w=csv.writer(f); w.writerow(['id','name','route','dep_acc','category','mobile','national_id'])
    for r in ws.iter_rows(min_row=2, values_only=True):
        i,n,nid,m=r[:4]
        if not clean(i): continue
        assert clean(i) not in seen,'duplicate ID '+clean(i); seen.add(clean(i))
        w.writerow([clean(i),' '.join(clean(n).split()),'','','',clean(m),clean(nid)])
print(len(seen),'rows -> employees_import.csv')
