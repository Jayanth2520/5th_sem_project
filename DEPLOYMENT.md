# SENTINEL — Streamlit Community Cloud & Multi-DBMS Deployment Guide

**Project:** MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR  
**Institution:** Siddaganga Institute of Technology (SIT), Tumakuru (2026–27)

---

## 1. End-User Browser Access (No Setup Required)
When hosted on Streamlit Community Cloud, end users require **zero local installations**:
- Any modern web browser (Chrome, Edge, Safari, Firefox)
- Works across **Windows, Linux, macOS, Android, iOS, tablets, and desktops**
- Mobile-friendly responsive layout (`st.grid`, pagination `25 rows/page`, compact card view toggle on telemetry tables)

---

## 2. Preserved Streamlit Community Cloud Configuration
- **GitHub Repository:** `Jayanth2520/5th_sem_project`
- **Branch:** `main`
- **Main Entrypoint:** `app.py`
- **Theme & Server Config:** `.streamlit/config.toml`
- **Dependencies:** `requirements.txt` (`streamlit>=1.56.0`, `plotly>=5.18.0`, `pandas>=2.0.0`, `psycopg2-binary>=2.9.9`, `PyMySQL>=1.1.0`)

---

## 3. Data Persistence & Multi-User Isolation Strategy

### A. Default Zero-Config Mode (Ephemeral Session-Isolated SQLite on Cloud)
- When deployed on Streamlit Community Cloud without an external database secret, SENTINEL detects the Cloud environment and assigns each visitor browser session a separate temporary SQLite workspace (`/tmp/sentinel_ws_<session_uid>.db`).
- **Why:** Prevents Visitor A from viewing or overwriting Visitor B's simulated events, incidents, or audit logs.
- **Limitation:** Streamlit Community Cloud filesystems are **ephemeral**; container restarts or idle sleep reset local SQLite files. Always export CSV/PDF reports or configure an external PostgreSQL/MySQL DBMS when permanent storage is needed.

### B. Optional Permanent Storage (PostgreSQL or MySQL via Secrets)
To persist events, incidents, audit logs, and scenario reports permanently across Cloud restarts, open **App Settings → Secrets** on Streamlit Community Cloud and add **one** connection string:

```toml
# Option 1: PostgreSQL (Neon / Supabase / RDS / self-hosted)
DATABASE_URL = "postgresql://username:password@db-host:5432/sentinel"

# Option 2: MySQL / MariaDB
# DATABASE_URL = "mysql://username:password@db-host:3306/sentinel"
```

Never commit `.streamlit/secrets.toml` or database credentials to GitHub (`.streamlit/secrets.toml` is listed in `.gitignore`).

---

## 4. Resource Optimization for Streamlit Community Cloud
- **Lightweight Dependencies:** Zero LLM/PyTorch/GPU packages; runs cleanly within Streamlit Community Cloud's CPU/RAM budget.
- **Caching:** `@st.cache_data` caches static RBAC role matrices, asset tables, and rule definitions (`ui_components.py`); `@st.cache_resource` reuses database connections safely per backend URL / session scope.
- **Pagination & Batching:** Telemetry tables paginate in chunks of `25` rows, and large scenario batches use configurable chunked execution (`Sequential` or bounded `Parallel`) with Pause/Resume/Stop controls.

---

## 5. Running Locally (Optional Developer Setup)
```bash
cd SENTINEL_v3
./run.sh
```
Or run automated verification checks:
```bash
.venv/bin/python tests.py
```
