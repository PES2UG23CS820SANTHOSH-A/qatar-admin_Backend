# Qatar Foundation — Admin Portal Backend

## Setup & Run (3 steps)

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the server
```bash
python app.py
```

### 3. Open in browser
```
http://localhost:5000
```

---

## API ENN POINTS

| Endpoint | Method | Description |
|---|---|---|
| `/api/signup` | POST | Create admin account |
| `/api/login` | POST | Login + session |
| `/api/logout` | POST | Clear session |
| `/api/me` | GET | Check active session |
| `/api/forgot-password` | POST | Generate reset link (logged to console) |
| `/api/reset-password` | POST | Reset via token |
| `/api/opportunities` | GET | List all opportunities for logged-in admin |
| `/api/opportunities` | POST | Create new opportunity |
| `/api/opportunities/<id>` | PUT | Edit opportunity |
| `/api/opportunities/<id>` | DELETE | Delete opportunity |

## Database
- postgresql: `admin.db` (auto-created on first run, no setup needed)
- All data persists across restarts

## Notes
- No API keys required — everything runs locally
- Password reset links are printed to the console (no email needed)
- Each admin only sees their own opportunities
- Session lasts until browser closes (or 30 days if "Remember Me" is checked)
