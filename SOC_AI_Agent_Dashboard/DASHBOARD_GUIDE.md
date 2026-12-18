# SOC AI Agent — Streamlit Dashboard

## What was added
- `dashboard.py`: a Streamlit dashboard for the existing SOC investigation report.
- `requirements-dashboard.txt`: dashboard dependencies.

The original `agent.py`, `tools.py`, `requirements.txt`, `README.md`, and sample
`offline_report.json` are included without changing their contents. The Python
investigation logic remains unchanged.

## Run on Windows (VS Code / PowerShell)

1. Extract this ZIP file.
2. Open the extracted `SOC_AI_Agent_Dashboard` folder in VS Code.
3. Open Terminal → New Terminal.
4. Create a virtual environment:

   ```powershell
   py -m venv .venv
   ```

5. Install dashboard dependencies:

   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements-dashboard.txt
   ```

6. Start the dashboard:

   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run dashboard.py
   ```

7. Streamlit opens the dashboard in your browser (usually
   `http://localhost:8501`).

## Use the dashboard
- The sample incident report is loaded automatically from `offline_report.json`.
- Select an incident number in the sidebar and click **Run investigation** to
  execute the existing `agent.py` and refresh the local JSON report.
- Use the tabs to review incident overview, available evidence, timeline,
  proposed response actions, and raw JSON.
- Download the report from the **Raw report** tab.

## Important notes
- This dashboard is a report viewer and launcher for the existing offline agent.
- It does not execute password resets, session revocation, inbox-rule removal,
  or any other response action.
- The current report schema stores login totals but not the full sign-in rows;
  therefore, the dashboard does not invent a detailed sign-in timeline.
- To use real Microsoft Sentinel, configure Azure credentials and the workspace
  according to the original README. The existing `agent.py` currently returns
  a message instead of creating a report when real-workspace mode is selected;
  this dashboard does not change that behavior.
