# Deploy: Supabase + Vercel
1. Supabase: create project. Open supabase/schema.sql, change CHANGE-ME-NOW to your admin password, paste into SQL Editor, Run.
2. Data: python3 tools/xlsx_to_csv.py Data.xlsx, then Table Editor > employees > Import CSV (employees_import.csv).
   Delete employees_import.csv afterwards (it holds plain national IDs).
3. Project Settings > API: copy Project URL + anon/publishable key into SB_URL / SB_KEY in index.html.
4. Vercel: `vercel --prod` in this folder (or drag it into vercel.com/new). No build step.
5. Test: claim a code, download, then Admin > password: the log should show the attempts.
