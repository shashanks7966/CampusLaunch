import base64, hashlib, hmac, json, os, re, secrets, time
from urllib.parse import quote, urlencode
from contextlib import asynccontextmanager
from typing import Optional

import httpx
try:
    import anthropic  # the AI assistant needs this library; the rest of the site works without it
except ImportError:
    anthropic = None
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field
from typing import Literal

load_dotenv()  # reads the .env file when running on your own computer
DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is not set. Add your Neon connection string (see .env.example).")
SECRET = os.getenv("SECRET_KEY", "dev-secret-change-me")
ORIGINS = os.getenv("ALLOWED_ORIGINS", "*").split(",")
BACKEND_URL = os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")   # public address of THIS backend
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5500").rstrip("/")  # public address of the website
PROVIDERS = {
    "google": dict(auth="https://accounts.google.com/o/oauth2/v2/auth", token="https://oauth2.googleapis.com/token",
                   info="https://openidconnect.googleapis.com/v1/userinfo", scope="openid email profile"),
    "github": dict(auth="https://github.com/login/oauth/authorize", token="https://github.com/login/oauth/access_token",
                   info="https://api.github.com/user", scope="read:user"),
    "linkedin": dict(auth="https://www.linkedin.com/oauth/v2/authorization", token="https://www.linkedin.com/oauth/v2/accessToken",
                     info="https://api.linkedin.com/v2/userinfo", scope="openid profile email"),
}

# A small pool of reusable database connections (faster than reconnecting every request)
pool = ConnectionPool(
    DATABASE_URL, min_size=1, max_size=5, open=False,
    check=ConnectionPool.check_connection,  # drops connections Neon closed while idle
    kwargs={"row_factory": dict_row, "prepare_threshold": None, "connect_timeout": 15},
)

TS = "TEXT DEFAULT to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI')"
SCHEMA = f"""
CREATE TABLE IF NOT EXISTS users(
  id SERIAL PRIMARY KEY, usn TEXT UNIQUE, name TEXT NOT NULL, college TEXT NOT NULL,
  department TEXT DEFAULT '', year INTEGER DEFAULT 1, skills TEXT DEFAULT '', interests TEXT DEFAULT '',
  email TEXT DEFAULT '', phone TEXT DEFAULT '', role TEXT DEFAULT 'student', salt TEXT NOT NULL, pw TEXT NOT NULL, created_at {TS});
CREATE TABLE IF NOT EXISTS projects(
  id SERIAL PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL, description TEXT NOT NULL, category TEXT DEFAULT 'Other',
  technologies TEXT DEFAULT '', required_skills TEXT DEFAULT '', goals TEXT DEFAULT '',
  status TEXT DEFAULT 'Planning', team_size INTEGER DEFAULT 5, location TEXT DEFAULT '',
  meeting_time TEXT DEFAULT '', roles_needed TEXT DEFAULT '', branch_restrictions TEXT DEFAULT '', created_at {TS});
CREATE TABLE IF NOT EXISTS members(
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT DEFAULT 'Member', joined_at {TS}, PRIMARY KEY(project_id, user_id));
CREATE TABLE IF NOT EXISTS requests(
  id SERIAL PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, status TEXT DEFAULT 'pending',
  created_at {TS}, UNIQUE(project_id, user_id));
CREATE TABLE IF NOT EXISTS notifications(
  id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text TEXT NOT NULL, is_read INTEGER DEFAULT 0, created_at {TS});
CREATE TABLE IF NOT EXISTS activity(
  id SERIAL PRIMARY KEY, text TEXT NOT NULL, created_at {TS});
CREATE TABLE IF NOT EXISTS ratings(
  id SERIAL PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  rater_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ratee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stars INTEGER NOT NULL, would_again INTEGER DEFAULT 1, comment TEXT DEFAULT '',
  created_at {TS}, UNIQUE(project_id, rater_id, ratee_id));
CREATE TABLE IF NOT EXISTS social_accounts(
  id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL, provider_id TEXT NOT NULL, handle TEXT DEFAULT '', created_at {TS}, UNIQUE(provider, provider_id));
"""


def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()


def make_token(uid, days):
    p = f"{uid}:{int(time.time() + days * 86400)}"
    sig = hmac.new(SECRET.encode(), p.encode(), "sha256").hexdigest()
    return base64.urlsafe_b64encode(f"{p}:{sig}".encode()).decode()


def read_token(t):
    try:
        uid, exp, sig = base64.urlsafe_b64decode(t.encode()).decode().split(":")
        good = hmac.new(SECRET.encode(), f"{uid}:{exp}".encode(), "sha256").hexdigest()
        if hmac.compare_digest(sig, good) and int(exp) > time.time():
            return int(uid)
    except Exception:
        pass
    return None


# ---------- Database helpers ----------
def get_db():
    with pool.connection() as conn:  # commits on success, rolls back on error
        yield conn


def q(db, sql, p=()):
    return db.execute(sql, p).fetchall()


def insert(db, sql, p=()):
    return db.execute(sql + " RETURNING id", p).fetchone()["id"]


def notify(db, uid, text):
    db.execute("INSERT INTO notifications(user_id,text) VALUES(%s,%s)", (uid, text))


def log(db, text):
    db.execute("INSERT INTO activity(text) VALUES(%s)", (text,))


def tokens(s):
    return {x.strip().lower() for x in (s or "").split(",") if x.strip()}


bearer = HTTPBearer(auto_error=False)


def optional_user(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer), db=Depends(get_db)):
    uid = read_token(creds.credentials) if creds else None
    if not uid:
        return None
    return db.execute("SELECT id,usn,name,college,department,year,skills,interests,email,phone,role, "
                      "(SELECT COUNT(*) FROM notifications n WHERE n.user_id=users.id AND n.is_read=0) AS unread FROM users WHERE id=%s", (uid,)).fetchone()


def current_user(u=Depends(optional_user)):
    if not u:
        raise HTTPException(401, "Please sign in")
    return u


def student_user(u=Depends(current_user)):
    if not u["usn"] or not u["college"] or not (u["email"] or u["phone"]):
        raise HTTPException(403, "Please add your USN, college and a phone number or email in your profile first")
    return u


def admin_user(u=Depends(current_user)):
    if u["role"] != "admin":
        raise HTTPException(403, "Admins only")
    return u


# ---------- Setup + sample data ----------
def seed(db):
    coll = "Demo Institute of Technology"
    admin_pw = os.getenv("ADMIN_PASSWORD", "admin123")
    people = [
        ("ADMIN001", "Platform Admin", admin_pw, "admin", "Administration", 4, "", ""),
        ("DEMO001", "Demo Student", "demo1234", "student", "Computer Science", 3, "Flutter, UI Design, Python", "Mobile, Web"),
        ("1XX21CS002", "Aarav Rao", "student123", "student", "Computer Science", 3, "Machine Learning, Python", "AI/ML"),
        ("1XX21EC010", "Meera Nair", "student123", "student", "Electronics", 3, "Arduino, Electronics", "IoT, Hardware"),
        ("1XX22IS005", "Kiran Shah", "student123", "student", "Information Science", 2, "React, UI Design", "Web"),
    ]
    ids, names = {}, {}
    for usn, name, pw, role, dep, yr, sk, it in people:
        salt = secrets.token_hex(16)
        ids[usn] = insert(db, "INSERT INTO users(usn,name,college,department,year,skills,interests,role,salt,pw) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                          (usn, name, coll, dep, yr, sk, it, role, salt, hash_pw(pw, salt)))
        names[usn] = name
    projs = [
        ("DEMO001", "Campus Carpool", "Match students travelling the same route to save fuel and money.", "Mobile", "Flutter, Firebase", "Flutter, UI Design", "Launch beta to 100 students", "In Progress",
         5, "Innovation Hub 204", "Tuesdays at 5 PM", "Frontend Dev (Flutter), UI/UX Designer (Figma)"),
        ("1XX21CS002", "Study Buddy Matcher", "Recommend study partners using course and skill similarity.", "AI/ML", "Python, scikit-learn", "Machine Learning, Python", "Working prototype in 6 weeks", "Planning",
         4, "Library West Wing", "Wednesdays at 4 PM", "ML Engineer, Backend Dev"),
        ("1XX21EC010", "Smart Hostel Energy Monitor", "Sensors that track room power use and show live usage.", "IoT", "Arduino, MQTT", "Arduino, Electronics", "Deploy in one hostel block", "In Progress",
         6, "Mech Lab 202", "Thursdays at 6 PM", "Hardware Designer (Arduino/IoT), Data Analyst"),
        ("1XX22IS005", "Lost & Found Portal", "One place for students to report and recover lost items.", "Web", "React, Node", "React, UI Design", "Go live before the next semester", "Planning",
         4, "Design Studio", "Fridays at 3 PM", "Frontend Dev (React), QA Tester"),
    ]
    pid = []
    for owner, t, d, cat, tech, req, goals, st, size, loc, when, roles in projs:
        p = insert(db, "INSERT INTO projects(owner_id,title,description,category,technologies,required_skills,goals,status,team_size,location,meeting_time,roles_needed) "
                       "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", (ids[owner], t, d, cat, tech, req, goals, st, size, loc, when, roles))
        pid.append(p)
        db.execute("INSERT INTO members(project_id,user_id,role) VALUES(%s,%s,'Lead')", (p, ids[owner]))
        log(db, f"{names[owner]} created “{t}”")
    db.execute("INSERT INTO members(project_id,user_id,role) VALUES(%s,%s,'Developer')", (pid[1], ids["DEMO001"]))
    db.execute("INSERT INTO members(project_id,user_id,role) VALUES(%s,%s,'Hardware')", (pid[0], ids["1XX21EC010"]))
    db.execute("INSERT INTO requests(project_id,user_id) VALUES(%s,%s)", (pid[0], ids["1XX22IS005"]))
    notify(db, ids["DEMO001"], "Kiran Shah requested to join “Campus Carpool”")
    notify(db, ids["DEMO001"], "Welcome to CampusLaunch!")
    log(db, "Demo Student joined “Study Buddy Matcher”")


SAMPLE_CONTACTS = {"DEMO001": "demo@campuslaunch.example", "1XX21CS002": "aarav@campuslaunch.example",
                   "1XX21EC010": "meera@campuslaunch.example", "1XX22IS005": "kiran@campuslaunch.example"}


def init_db():
    with pool.connection() as db:
        db.execute(SCHEMA)
        for t in ("users", "projects", "members", "requests", "notifications", "activity", "social_accounts", "ratings"):
            db.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")  # keeps Supabase's public web API away from these tables
        db.execute("ALTER TABLE users ALTER COLUMN usn DROP NOT NULL")  # upgrade for existing databases
        for col in ("projects(owner_id)", "members(user_id)", "requests(user_id)", "requests(project_id)", "notifications(user_id)", "social_accounts(user_id)", "ratings(ratee_id)"):
            db.execute(f"CREATE INDEX IF NOT EXISTS idx_{col.replace('(', '_').replace(')', '')} ON {col}")  # keeps lookups fast as data grows
        if not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            seed(db)  # sample data is only added to an empty database
        db.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT DEFAULT ''")  # upgrade for existing databases
        db.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT DEFAULT ''")
        db.execute("ALTER TABLE social_accounts ADD COLUMN IF NOT EXISTS handle TEXT DEFAULT ''")
        for usn, mail in SAMPLE_CONTACTS.items():  # sample accounts get a contact so the demo keeps working
            db.execute("UPDATE users SET email=%s WHERE usn=%s AND COALESCE(email,'')='' AND COALESCE(phone,'')=''", (mail, usn))
        pw = os.getenv("ADMIN_PASSWORD")
        if pw:  # keeps the admin password in sync with the environment setting
            salt = secrets.token_hex(16)
            db.execute("UPDATE users SET salt=%s, pw=%s WHERE usn='ADMIN001'", (salt, hash_pw(pw, salt)))


@asynccontextmanager
async def lifespan(app):
    pool.open()
    init_db()
    startup_notes()
    yield
    pool.close()


app = FastAPI(title="CampusLaunch API", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_methods=["*"], allow_headers=["*"])


@app.api_route("/", methods=["GET", "HEAD"])  # monitors often check with HEAD; this keeps them from seeing an error
def health():
    return {"status": "ok"}


# ---------- Schemas ----------
class Reg(BaseModel):
    usn: str = Field(min_length=3, max_length=30)
    name: str = Field(min_length=1, max_length=100)
    college: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=6, max_length=100)
    department: str = Field("", max_length=100)
    year: int = Field(1, ge=1, le=6)
    email: str = Field("", max_length=200)
    phone: str = Field("", max_length=30)


class Login(BaseModel):
    usn: str
    password: str
    remember: bool = False


class Profile(BaseModel):
    usn: Optional[str] = Field(None, min_length=3, max_length=30)
    email: Optional[str] = Field(None, max_length=200)
    phone: Optional[str] = Field(None, max_length=30)
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    college: Optional[str] = Field(None, min_length=1, max_length=200)
    department: Optional[str] = Field(None, max_length=100)
    year: Optional[int] = Field(None, ge=1, le=6)
    skills: Optional[str] = Field(None, max_length=300)
    interests: Optional[str] = Field(None, max_length=300)


class ProjectIn(BaseModel):
    title: str = Field(min_length=3, max_length=150)
    description: str = Field(min_length=10, max_length=5000)
    category: str = Field("Other", max_length=50)
    technologies: str = Field("", max_length=300)
    required_skills: str = Field("", max_length=300)
    goals: str = Field("", max_length=1000)
    status: str = Field("Planning", pattern="^(Planning|In Progress|Completed)$")
    team_size: int = Field(5, ge=2, le=50)
    location: str = Field("", max_length=150)
    meeting_time: str = Field("", max_length=100)
    roles_needed: str = Field("", max_length=300)
    branch_restrictions: str = Field("", max_length=200)


class RoleIn(BaseModel):
    role: str = Field(min_length=1, max_length=50)


# ---------- Auth & profile ----------
def clean_contact(email, phone):
    email = (email or "").strip().lower()
    phone = re.sub(r"[\s\-()]", "", phone or "")
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(400, "Enter a valid email address")
    if phone and not re.fullmatch(r"\+?\d{7,15}", phone):
        raise HTTPException(400, "Enter a valid phone number (7 to 15 digits, may start with +)")
    return email, phone


def phone_key(phone):
    return re.sub(r"\D", "", phone or "")[-10:]  # +91 98765 43210 and 9876543210 count as the same number


def check_contact_unique(db, email, phone, exclude_id=0):
    """Reject an email or phone number that another account already uses."""
    if email and db.execute("SELECT 1 FROM users WHERE lower(email)=%s AND id!=%s", (email, exclude_id)).fetchone():
        raise HTTPException(409, "This email is already used by another account")
    if phone and db.execute("SELECT 1 FROM users WHERE RIGHT(regexp_replace(phone,'\\D','','g'),10)=%s AND id!=%s",
                            (phone_key(phone), exclude_id)).fetchone():
        raise HTTPException(409, "This phone number is already used by another account")


@app.post("/register", status_code=201)
def register(d: Reg, db=Depends(get_db)):
    usn = d.usn.strip().upper()
    email, phone = clean_contact(d.email, d.phone)
    if not (email or phone):
        raise HTTPException(400, "Please add a phone number or email so project owners can reach you")
    if db.execute("SELECT 1 FROM users WHERE usn=%s", (usn,)).fetchone():
        raise HTTPException(409, "USN already registered")
    check_contact_unique(db, email, phone)
    salt = secrets.token_hex(16)
    uid = insert(db, "INSERT INTO users(usn,name,college,department,year,email,phone,salt,pw) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                 (usn, d.name, d.college, d.department, d.year, email, phone, salt, hash_pw(d.password, salt)))
    notify(db, uid, "Welcome to CampusLaunch! Complete your profile to get project recommendations.")
    log(db, f"{d.name} joined CampusLaunch")
    return {"token": make_token(uid, 1)}


@app.post("/login")
def login(d: Login, db=Depends(get_db)):
    u = db.execute("SELECT id,salt,pw FROM users WHERE usn=%s", (d.usn.strip().upper(),)).fetchone()
    if not u or not hmac.compare_digest(u["pw"], hash_pw(d.password, u["salt"])):
        raise HTTPException(401, "Wrong USN or password")
    return {"token": make_token(u["id"], 30 if d.remember else 1)}


@app.post("/demo")
def demo(db=Depends(get_db)):
    u = db.execute("SELECT id FROM users WHERE usn='DEMO001'").fetchone()
    if not u:
        raise HTTPException(404, "Demo account not found")
    return {"token": make_token(u["id"], 1)}


@app.get("/me")
def me(u=Depends(current_user), db=Depends(get_db)):
    return u


@app.put("/me")
def update_me(d: Profile, u=Depends(current_user), db=Depends(get_db)):
    data = d.model_dump(exclude_none=True)
    if "usn" in data:  # students can correct their USN, as long as nobody else has it
        new = data["usn"].strip().upper()
        if new == u["usn"]:
            data.pop("usn")
        elif db.execute("SELECT 1 FROM users WHERE usn=%s AND id!=%s", (new, u["id"])).fetchone():
            raise HTTPException(409, "That USN is already registered")
        else:
            data["usn"] = new
    if "email" in data or "phone" in data:
        email, phone = clean_contact(data.get("email", u["email"]), data.get("phone", u["phone"]))
        if not (email or phone):
            raise HTTPException(400, "Keep at least one contact detail (phone or email)")
        data["email"], data["phone"] = email, phone
        check_contact_unique(db, email if email != (u["email"] or "").lower() else "",
                             phone if phone_key(phone) != phone_key(u["phone"]) else "", u["id"])  # only changed values
    if data:
        db.execute(f"UPDATE users SET {','.join(k + '=%s' for k in data)} WHERE id=%s", (*data.values(), u["id"]))
    return {"ok": True}


# ---------- Projects ----------
@app.get("/projects")
def list_projects(q_: Optional[str] = Query(None, alias="q"), category: str = "", status: str = "", db=Depends(get_db)):
    sql = ("SELECT p.*, u.name AS owner_name, u.department AS owner_department, u.year AS owner_year, "
           "(SELECT COUNT(*) FROM members m WHERE m.project_id=p.id) AS member_count "
           "FROM projects p JOIN users u ON u.id=p.owner_id WHERE 1=1")
    p = []
    if q_:
        sql += " AND (p.title ILIKE %s OR p.description ILIKE %s OR p.technologies ILIKE %s OR p.required_skills ILIKE %s)"
        p += [f"%{q_}%"] * 4
    if category:
        sql += " AND p.category=%s"; p.append(category)
    if status:
        sql += " AND p.status=%s"; p.append(status)
    return q(db, sql + " ORDER BY p.id DESC", p)


@app.post("/projects", status_code=201)
def create_project(d: ProjectIn, u=Depends(student_user), db=Depends(get_db)):
    pid = insert(db, "INSERT INTO projects(owner_id,title,description,category,technologies,required_skills,goals,status,team_size,location,meeting_time,roles_needed,branch_restrictions) "
                     "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                 (u["id"], d.title, d.description, d.category, d.technologies, d.required_skills, d.goals, d.status,
                  d.team_size, d.location, d.meeting_time, d.roles_needed, d.branch_restrictions))
    db.execute("INSERT INTO members(project_id,user_id,role) VALUES(%s,%s,'Lead')", (pid, u["id"]))
    log(db, f"{u['name']} created “{d.title}”")
    return {"id": pid}


def get_project(db, pid):
    p = db.execute("SELECT * FROM projects WHERE id=%s", (pid,)).fetchone()
    if not p:
        raise HTTPException(404, "Project not found")
    return p


@app.get("/projects/{pid}")
def project_detail(pid: int, u=Depends(optional_user), db=Depends(get_db)):
    p = get_project(db, pid)
    p["members"] = q(db, "SELECT u.id,u.name,u.department,u.skills,u.email,u.phone,m.role FROM members m JOIN users u ON u.id=m.user_id WHERE m.project_id=%s ORDER BY m.joined_at, u.id", (pid,))
    p["owner_name"] = next((m["name"] for m in p["members"] if m["id"] == p["owner_id"]), "")
    p["is_member"] = bool(u) and any(m["id"] == u["id"] for m in p["members"])
    if not (p["is_member"] or (u and u["role"] == "admin")):  # contact details are only shown to teammates
        for m in p["members"]:
            m.pop("email", None); m.pop("phone", None)
    r = db.execute("SELECT status FROM requests WHERE project_id=%s AND user_id=%s", (pid, u["id"])).fetchone() if u else None
    p["my_request"] = r["status"] if r else None
    return p


@app.put("/projects/{pid}")
def edit_project(pid: int, d: ProjectIn, u=Depends(current_user), db=Depends(get_db)):
    p = get_project(db, pid)
    if p["owner_id"] != u["id"] and u["role"] != "admin":
        raise HTTPException(403, "Only the owner can edit this project")
    db.execute("UPDATE projects SET title=%s,description=%s,category=%s,technologies=%s,required_skills=%s,goals=%s,status=%s,"
               "team_size=%s,location=%s,meeting_time=%s,roles_needed=%s,branch_restrictions=%s WHERE id=%s",
               (d.title, d.description, d.category, d.technologies, d.required_skills, d.goals, d.status,
                d.team_size, d.location, d.meeting_time, d.roles_needed, d.branch_restrictions, pid))
    if d.status != p["status"]:
        for m in q(db, "SELECT user_id FROM members WHERE project_id=%s AND user_id!=%s", (pid, u["id"])):
            notify(db, m["user_id"], f"“{d.title}” is now {d.status}" + (". Please rate your teammates" if d.status == "Completed" else ""))
        log(db, f"“{d.title}” moved to {d.status}")
    return {"ok": True}


@app.delete("/projects/{pid}")
def delete_project(pid: int, u=Depends(current_user), db=Depends(get_db)):
    p = get_project(db, pid)
    if p["owner_id"] != u["id"] and u["role"] != "admin":
        raise HTTPException(403, "Only the owner or an admin can delete this project")
    for m in q(db, "SELECT user_id FROM members WHERE project_id=%s AND user_id!=%s", (pid, u["id"])):
        notify(db, m["user_id"], f"“{p['title']}” was removed")
    db.execute("DELETE FROM projects WHERE id=%s", (pid,))
    return {"ok": True}


# ---------- Collaboration ----------
@app.post("/projects/{pid}/request", status_code=201)
def request_join(pid: int, u=Depends(student_user), db=Depends(get_db)):
    p = get_project(db, pid)
    if pending_leader_ratings(db, u["id"]):
        raise HTTPException(403, "Please rate the leader of your completed project before joining a new one (Dashboard → Rate now)")
    if db.execute("SELECT 1 FROM members WHERE project_id=%s AND user_id=%s", (pid, u["id"])).fetchone():
        raise HTTPException(409, "You are already on this team")
    if db.execute("SELECT COUNT(*) AS c FROM members WHERE project_id=%s", (pid,)).fetchone()["c"] >= p["team_size"]:
        raise HTTPException(400, "This team is full")
    r = db.execute("SELECT status FROM requests WHERE project_id=%s AND user_id=%s", (pid, u["id"])).fetchone()
    if r and r["status"] == "pending":
        raise HTTPException(409, "Request already pending")
    if r:
        db.execute("UPDATE requests SET status='pending' WHERE project_id=%s AND user_id=%s", (pid, u["id"]))
    else:
        db.execute("INSERT INTO requests(project_id,user_id) VALUES(%s,%s)", (pid, u["id"]))
    notify(db, p["owner_id"], f"{u['name']} requested to join “{p['title']}”")
    return {"ok": True}


def decide(rid, accept, u, db):
    r = db.execute("SELECT r.id, r.project_id, r.user_id, r.status, p.owner_id, p.title, p.team_size "
                   "FROM requests r JOIN projects p ON p.id=r.project_id WHERE r.id=%s", (rid,)).fetchone()
    if not r:
        raise HTTPException(404, "Request not found")
    if r["owner_id"] != u["id"]:
        raise HTTPException(403, "Only the project owner can decide")
    if r["status"] != "pending":
        raise HTTPException(409, "Already decided")
    if accept and db.execute("SELECT COUNT(*) AS c FROM members WHERE project_id=%s", (r["project_id"],)).fetchone()["c"] >= r["team_size"]:
        raise HTTPException(400, "Team is full")
    db.execute("UPDATE requests SET status=%s WHERE id=%s", ("accepted" if accept else "rejected", rid))
    if accept:
        db.execute("INSERT INTO members(project_id,user_id) VALUES(%s,%s) ON CONFLICT DO NOTHING", (r["project_id"], r["user_id"]))
        log(db, f"A new member joined “{r['title']}”")
    notify(db, r["user_id"], f"Your request to join “{r['title']}” was {'accepted' if accept else 'rejected'}")
    return {"ok": True}


@app.delete("/projects/{pid}/request")
def withdraw_request(pid: int, u=Depends(current_user), db=Depends(get_db)):
    r = db.execute("DELETE FROM requests WHERE project_id=%s AND user_id=%s AND status='pending' RETURNING id", (pid, u["id"])).fetchone()
    if not r:
        raise HTTPException(404, "You have no pending request for this project")
    return {"ok": True}


@app.post("/requests/{rid}/accept")
def accept(rid: int, u=Depends(current_user), db=Depends(get_db)):
    return decide(rid, True, u, db)


@app.post("/requests/{rid}/reject")
def reject(rid: int, u=Depends(current_user), db=Depends(get_db)):
    return decide(rid, False, u, db)


@app.delete("/projects/{pid}/leave")
def leave(pid: int, u=Depends(current_user), db=Depends(get_db)):
    p = get_project(db, pid)
    if p["owner_id"] == u["id"]:
        raise HTTPException(400, "Owners can't leave; delete the project instead")
    db.execute("DELETE FROM members WHERE project_id=%s AND user_id=%s", (pid, u["id"]))
    db.execute("DELETE FROM requests WHERE project_id=%s AND user_id=%s", (pid, u["id"]))
    notify(db, p["owner_id"], f"{u['name']} left “{p['title']}”")
    return {"ok": True}


@app.put("/projects/{pid}/members/{uid}/role")
def set_role(pid: int, uid: int, d: RoleIn, u=Depends(current_user), db=Depends(get_db)):
    p = get_project(db, pid)
    if p["owner_id"] != u["id"]:
        raise HTTPException(403, "Only the owner can assign roles")
    if not db.execute("SELECT 1 FROM members WHERE project_id=%s AND user_id=%s", (pid, uid)).fetchone():
        raise HTTPException(404, "Not a team member")
    db.execute("UPDATE members SET role=%s WHERE project_id=%s AND user_id=%s", (d.role, pid, uid))
    if uid != u["id"]:
        notify(db, uid, f"Your role in “{p['title']}” is now {d.role}")
    return {"ok": True}


# ---------- Teammate ratings ----------
MIN_RATING_TEAM = 3  # tiny teams are easy to game, so ratings open from 3 members


class RateIn(BaseModel):
    ratee_id: int
    stars: int = Field(ge=1, le=5)
    would_again: bool = True
    comment: str = Field("", max_length=300)


def pending_leader_ratings(db, uid):
    """Completed projects where this member still has to rate the leader."""
    return q(db, "SELECT p.id AS project_id, p.title, p.owner_id AS ratee_id, ow.name AS ratee_name FROM members m "
                 "JOIN projects p ON p.id=m.project_id JOIN users ow ON ow.id=p.owner_id "
                 "WHERE m.user_id=%s AND p.status='Completed' AND p.owner_id!=%s "
                 "AND (SELECT COUNT(*) FROM members x WHERE x.project_id=p.id)>=%s "
                 "AND NOT EXISTS (SELECT 1 FROM ratings r WHERE r.project_id=p.id AND r.rater_id=%s AND r.ratee_id=p.owner_id)",
             (uid, uid, MIN_RATING_TEAM, uid))


@app.get("/me/pending-ratings")
def my_pending_ratings(u=Depends(current_user), db=Depends(get_db)):
    return pending_leader_ratings(db, u["id"])


@app.get("/projects/{pid}/ratings")
def project_ratings(pid: int, u=Depends(current_user), db=Depends(get_db)):
    p = get_project(db, pid)
    team = q(db, "SELECT u.id,u.name,m.role FROM members m JOIN users u ON u.id=m.user_id WHERE m.project_id=%s ORDER BY m.joined_at,u.id", (pid,))
    if not any(m["id"] == u["id"] for m in team):
        raise HTTPException(403, "Only team members can rate teammates")
    if p["status"] != "Completed":
        raise HTTPException(400, "You can rate teammates once the project is marked Completed")
    if len(team) < MIN_RATING_TEAM:
        raise HTTPException(400, f"Ratings open for teams of {MIN_RATING_TEAM} or more members")
    done = {r["ratee_id"] for r in q(db, "SELECT ratee_id FROM ratings WHERE project_id=%s AND rater_id=%s", (pid, u["id"]))}
    return {"title": p["title"], "people": [{"id": m["id"], "name": m["name"], "role": m["role"],
                                             "is_leader": m["id"] == p["owner_id"], "done": m["id"] in done}
                                            for m in team if m["id"] != u["id"]]}


@app.post("/projects/{pid}/ratings", status_code=201)
def rate_teammate(pid: int, d: RateIn, u=Depends(current_user), db=Depends(get_db)):
    project_ratings(pid, u, db)  # same checks as the list: member, completed, big enough team
    if d.ratee_id == u["id"]:
        raise HTTPException(400, "You can't rate yourself")
    if not db.execute("SELECT 1 FROM members WHERE project_id=%s AND user_id=%s", (pid, d.ratee_id)).fetchone():
        raise HTTPException(400, "That person was not on this team")
    if db.execute("SELECT 1 FROM ratings WHERE project_id=%s AND rater_id=%s AND ratee_id=%s", (pid, u["id"], d.ratee_id)).fetchone():
        raise HTTPException(409, "You already rated this person")
    db.execute("INSERT INTO ratings(project_id,rater_id,ratee_id,stars,would_again,comment) VALUES(%s,%s,%s,%s,%s,%s)",
               (pid, u["id"], d.ratee_id, d.stars, 1 if d.would_again else 0, d.comment.strip()))
    return {"ok": True}


# ---------- Viewing a teammate's profile ----------
# Allowed: yourself, an admin, or people on the same project (and, for the owner, people waiting to join it).
CAN_VIEW_SQL = """SELECT 1 FROM projects p
WHERE (p.owner_id=%(v)s OR EXISTS (SELECT 1 FROM members m WHERE m.project_id=p.id AND m.user_id=%(v)s))
  AND (EXISTS (SELECT 1 FROM members m WHERE m.project_id=p.id AND m.user_id=%(t)s)
       OR (p.owner_id=%(v)s AND EXISTS (SELECT 1 FROM requests r WHERE r.project_id=p.id AND r.user_id=%(t)s AND r.status='pending')))
LIMIT 1"""
_repo_cache = {}  # GitHub username -> (time, repositories); avoids asking GitHub too often


def gh_headers():
    h = {"Accept": "application/vnd.github+json"}
    if os.getenv("GITHUB_TOKEN"):  # optional: raises GitHub's request limit a lot
        h["Authorization"] = "Bearer " + os.getenv("GITHUB_TOKEN")
    return h


def gh_get(url, **kw):
    r = httpx.get(url, headers=gh_headers(), timeout=6, **kw)
    if r.status_code == 401 and os.getenv("GITHUB_TOKEN"):  # token expired or revoked: carry on without it
        r = httpx.get(url, headers={"Accept": "application/vnd.github+json"}, timeout=6, **kw)
    return r


def github_handle(db, uid):
    r = db.execute("SELECT provider_id, handle FROM social_accounts WHERE user_id=%s AND provider='github'", (uid,)).fetchone()
    if not r:
        return ""
    if not r["handle"]:  # linked before usernames were saved: look it up once
        try:
            j = gh_get(f"https://api.github.com/user/{int(r['provider_id'])}").json()
            r["handle"] = str(j.get("login") or "")[:100]
            if r["handle"]:
                db.execute("UPDATE social_accounts SET handle=%s WHERE user_id=%s AND provider='github'", (r["handle"], uid))
        except Exception:
            pass
    return r["handle"] if re.fullmatch(r"[A-Za-z0-9-]{1,39}", r["handle"] or "") else ""


def github_repos(handle):
    hit = _repo_cache.get(handle)
    if hit and time.time() - hit[0] < 600:
        return hit[1]
    try:
        r = gh_get(f"https://api.github.com/users/{handle}/repos", params={"sort": "pushed", "per_page": 30, "type": "owner"})
        if r.status_code != 200:
            return None
        repos = [{"name": x["name"], "url": x["html_url"], "description": (x.get("description") or "")[:200], "language": x.get("language") or "",
                  "stars": x.get("stargazers_count", 0), "updated": (x.get("pushed_at") or "")[:10]} for x in r.json() if not x.get("fork")][:8]
    except Exception:
        return None
    _repo_cache[handle] = (time.time(), repos)
    return repos


@app.get("/users/{uid}/profile")
def user_profile(uid: int, u=Depends(current_user), db=Depends(get_db)):
    related = uid == u["id"] or u["role"] == "admin" or bool(db.execute(CAN_VIEW_SQL, {"v": u["id"], "t": uid}).fetchone())
    if not related and not db.execute("SELECT 1 FROM projects WHERE owner_id=%s LIMIT 1", (uid,)).fetchone():
        raise HTTPException(403, "You can only view people on your projects, people asking to join them, or a project's owner")
    p = db.execute("SELECT id,usn,name,college,department,year,skills,interests,email,phone,created_at FROM users WHERE id=%s", (uid,)).fetchone()
    if not p:
        raise HTTPException(404, "Student not found")
    if uid != u["id"] and u["role"] != "admin":  # phone numbers stay private so nobody gets spam calls
        p["phone_hidden"] = bool(p.pop("phone"))
        if not related:  # someone only looking at a project owner: no contact details at all until they are on the team
            p.pop("email"); p["contact_hidden"] = True; p["phone_hidden"] = False
    p["member_since"] = (p.pop("created_at") or "")[:10]
    p["led_count"] = db.execute("SELECT COUNT(*) AS n FROM projects WHERE owner_id=%s", (uid,)).fetchone()["n"]
    p["joined_count"] = db.execute("SELECT COUNT(*) AS n FROM members m JOIN projects pr ON pr.id=m.project_id WHERE m.user_id=%s AND pr.owner_id!=%s", (uid, uid)).fetchone()["n"]
    p["projects"] = q(db, "SELECT p.id,p.title,p.status,m.role FROM members m JOIN projects p ON p.id=m.project_id WHERE m.user_id=%s ORDER BY p.id DESC LIMIT 10", (uid,))
    r = db.execute("SELECT COUNT(*) AS n, AVG(stars) AS avg, COALESCE(SUM(would_again),0) AS w FROM ratings WHERE ratee_id=%s", (uid,)).fetchone()
    p["rating"] = {"count": r["n"]} if r["n"] < 3 else {"count": r["n"], "avg": round(float(r["avg"]), 1), "again_pct": round(100 * r["w"] / r["n"])}
    h = github_handle(db, uid)
    p["github"] = {"handle": h, "url": "https://github.com/" + h} if h else None
    p["repos"] = github_repos(h) if h else None  # None means GitHub could not be reached
    return p


# ---------- Dashboard & notifications ----------
def _rows(inner):
    return f"(SELECT COALESCE(json_agg(x), '[]'::json) FROM ({inner}) x)"


DASHBOARD_SQL = "SELECT " + ", ".join([
    _rows("SELECT id,title,status,category FROM projects WHERE owner_id=%(u)s ORDER BY id DESC") + " AS mine",
    _rows("SELECT p.id,p.title,p.status,p.category,m.role FROM members m JOIN projects p ON p.id=m.project_id "
          "WHERE m.user_id=%(u)s AND p.owner_id!=%(u)s ORDER BY p.id DESC") + " AS joined",
    _rows("SELECT r.id,p.id AS project_id,p.title,us.id AS user_id,us.name,us.skills,us.email,(COALESCE(us.phone,'')<>'') AS phone_hidden FROM requests r "
          "JOIN projects p ON p.id=r.project_id JOIN users us ON us.id=r.user_id "
          "WHERE p.owner_id=%(u)s AND r.status='pending' ORDER BY r.id DESC") + " AS incoming",
    _rows("SELECT r.status,p.id AS project_id,p.title FROM requests r JOIN projects p ON p.id=r.project_id "
          "WHERE r.user_id=%(u)s AND r.status!='accepted' ORDER BY r.id DESC") + " AS sent",
    _rows("SELECT id,text,is_read,created_at FROM notifications WHERE user_id=%(u)s ORDER BY id DESC LIMIT 10") + " AS notifications",
    _rows("SELECT text,created_at FROM activity ORDER BY id DESC LIMIT 8") + " AS activity",
    _rows("SELECT id,title,category,technologies,required_skills,status FROM projects WHERE owner_id!=%(u)s "
          "AND id NOT IN (SELECT project_id FROM members WHERE user_id=%(u)s) ORDER BY id DESC") + " AS cand",
])


@app.get("/dashboard")
def dashboard(u=Depends(current_user), db=Depends(get_db)):
    d = db.execute(DASHBOARD_SQL, {"u": u["id"]}).fetchone()  # everything in a single trip to the database
    wanted = tokens(u["skills"]) | tokens(u["interests"])
    cand = d.pop("cand")
    for c in cand:
        c["score"] = len(wanted & (tokens(c["required_skills"]) | tokens(c["technologies"]) | tokens(c["category"])))
    d["recommended"] = sorted(cand, key=lambda c: -c["score"])[:5]
    return d


@app.post("/notifications/read")
def mark_read(u=Depends(current_user), db=Depends(get_db)):
    db.execute("UPDATE notifications SET is_read=1 WHERE user_id=%s", (u["id"],))
    return {"ok": True}


# ---------- Admin ----------
@app.get("/admin/stats")
def stats(a=Depends(admin_user), db=Depends(get_db)):
    n = lambda t, w="TRUE": db.execute(f"SELECT COUNT(*) AS c FROM {t} WHERE {w}").fetchone()["c"]
    return {"students": n("users", "role='student'"), "projects": n("projects"), "pending_requests": n("requests", "status='pending'"),
            "memberships": n("members"), "by_status": q(db, "SELECT status, COUNT(*) AS count FROM projects GROUP BY status"),
            "activity": q(db, "SELECT text,created_at FROM activity ORDER BY id DESC LIMIT 10")}


@app.get("/admin/users")
def admin_users(a=Depends(admin_user), db=Depends(get_db)):
    return q(db, "SELECT id,usn,name,college,department,year,email,phone,role,created_at, "
                 "(SELECT COUNT(*) FROM projects p WHERE p.owner_id=users.id) AS projects FROM users ORDER BY id")


@app.delete("/admin/users/{uid}")
def admin_delete_user(uid: int, a=Depends(admin_user), db=Depends(get_db)):
    if uid == a["id"]:
        raise HTTPException(400, "You can't delete your own account")
    db.execute("DELETE FROM users WHERE id=%s", (uid,))
    return {"ok": True}


# ---------- Sign in with Google / GitHub / LinkedIn ----------
def sign(data, ttl):
    body = base64.urlsafe_b64encode(json.dumps({**data, "e": int(time.time() + ttl)}).encode()).decode()
    return body + "." + hmac.new(SECRET.encode(), body.encode(), "sha256").hexdigest()


def unsign(s):
    try:
        body, sig = s.rsplit(".", 1)
        if hmac.compare_digest(sig, hmac.new(SECRET.encode(), body.encode(), "sha256").hexdigest()):
            d = json.loads(base64.urlsafe_b64decode(body.encode()))
            if d["e"] > time.time():
                return d
    except Exception:
        pass
    return None


def creds(p):
    return os.getenv(f"{p.upper()}_CLIENT_ID"), os.getenv(f"{p.upper()}_CLIENT_SECRET")


def enabled():
    return [p for p in PROVIDERS if all(creds(p))]  # only providers whose keys you have set


def check_provider(p):
    if p not in enabled():
        raise HTTPException(404, "This sign-in option is not set up")


def back(fragment):
    return RedirectResponse(f"{FRONTEND_URL}/#{fragment}")


@app.get("/auth/providers")
def providers():
    return {"enabled": enabled()}


@app.get("/auth/linked")
def linked(u=Depends(current_user), db=Depends(get_db)):
    return {"linked": [r["provider"] for r in q(db, "SELECT provider FROM social_accounts WHERE user_id=%s", (u["id"],))]}


@app.post("/auth/{provider}/link")
def link_ticket(provider: str, u=Depends(current_user)):
    check_provider(provider)  # a short-lived ticket proves who is connecting the account
    return {"url": f"{BACKEND_URL}/auth/{provider}/login?ticket={sign({'u': u['id'], 'k': 'link'}, 300)}"}


@app.get("/auth/{provider}/login")
def oauth_login(provider: str, ticket: str = ""):
    check_provider(provider)
    link_uid = 0
    if ticket:
        t = unsign(ticket)
        if not t or t.get("k") != "link":
            raise HTTPException(400, "This link expired. Go back and try again.")
        link_uid = t["u"]
    nonce = secrets.token_urlsafe(16)
    state = sign({"p": provider, "n": nonce, "l": link_uid}, 600)
    cid, _ = creds(provider)
    params = {"client_id": cid, "redirect_uri": f"{BACKEND_URL}/auth/{provider}/callback",
              "response_type": "code", "scope": PROVIDERS[provider]["scope"], "state": state}
    resp = RedirectResponse(PROVIDERS[provider]["auth"] + "?" + urlencode(params))
    resp.set_cookie("oauth_nonce", nonce, max_age=600, httponly=True, samesite="lax", secure=BACKEND_URL.startswith("https"))
    return resp


@app.get("/auth/{provider}/callback")
def oauth_callback(provider: str, request: Request, code: str = "", state: str = "", error: str = "", db=Depends(get_db)):
    check_provider(provider)
    st = unsign(state) if state else None
    if error or not code or not st or st.get("p") != provider or not hmac.compare_digest(st["n"], request.cookies.get("oauth_nonce", "")):
        return back("error=" + quote("Sign-in was cancelled or expired. Please try again."))
    cid, secret = creds(provider)
    cfg = PROVIDERS[provider]
    try:
        with httpx.Client(timeout=15) as h:
            tok = h.post(cfg["token"], headers={"Accept": "application/json"}, data={
                "grant_type": "authorization_code", "code": code, "client_id": cid, "client_secret": secret,
                "redirect_uri": f"{BACKEND_URL}/auth/{provider}/callback"}).json()
            at = tok.get("access_token")
            info = h.get(cfg["info"], headers={"Authorization": f"Bearer {at}", "Accept": "application/json"}).json() if at else {}
        pid = str(info.get("sub") or info.get("id") or "")
        name = (info.get("name") or info.get("login") or "New Student")[:100]
        handle = str(info.get("login") or "")[:100] if provider == "github" else ""  # GitHub username
        email = str(info.get("email") or "")[:200]
        email = email.lower() if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) else ""
        if not pid:
            raise ValueError("no id")
    except Exception:
        return back("error=" + quote(f"Could not complete sign-in with {provider.title()}."))
    row = db.execute("SELECT user_id FROM social_accounts WHERE provider=%s AND provider_id=%s", (provider, pid)).fetchone()
    if row and handle:  # keep the stored username fresh if the student renamed it
        db.execute("UPDATE social_accounts SET handle=%s WHERE provider=%s AND provider_id=%s", (handle, provider, pid))
    link_uid = st.get("l", 0)
    if link_uid:  # connecting an extra login method to an existing account
        if row and row["user_id"] != link_uid:
            return back("error=" + quote("That account is already connected to another student."))
        if not row:
            db.execute("INSERT INTO social_accounts(user_id,provider,provider_id,handle) VALUES(%s,%s,%s,%s)", (link_uid, provider, pid, handle))
        resp = back("linked=" + provider)
    else:
        new = row is None
        if new:  # first social login: create the account, USN and college are added afterwards
            if email and db.execute("SELECT 1 FROM users WHERE lower(email)=%s", (email,)).fetchone():
                email = ""  # that email already belongs to another account; the student adds a contact later
            salt = secrets.token_hex(16)
            uid = insert(db, "INSERT INTO users(name,college,email,salt,pw) VALUES(%s,'',%s,%s,%s)", (name, email, salt, hash_pw(secrets.token_urlsafe(32), salt)))
            db.execute("INSERT INTO social_accounts(user_id,provider,provider_id,handle) VALUES(%s,%s,%s,%s)", (uid, provider, pid, handle))
            notify(db, uid, "Welcome to CampusLaunch! Add your USN and college to start joining projects.")
            log(db, f"{name} joined CampusLaunch")
        else:
            uid = row["user_id"]
        resp = back(f"token={make_token(uid, 7)}&new={int(new)}")
    db.commit()
    resp.delete_cookie("oauth_nonce")
    return resp


# ---------- AI help assistant ----------
ASSISTANT_SYSTEM = """You are the CampusLaunch help assistant. CampusLaunch is a website where engineering students share project ideas, find teammates by skills, and form teams. You only help people use the website. Be friendly and brief (under 120 words unless steps are needed). Use plain text with short numbered steps. Do not use markdown, bold, or tables.

What you know about the site:
- Sign in: with college USN and password, with "Continue with GitHub" (Google and LinkedIn may also appear), or Demo Mode to look around. "Remember me" keeps you signed in longer. There is no password reset yet: ask an admin to delete the account so you can register again.
- Sign up needs name, college, USN, password, and a phone number or email.
- Profile page: edit name, college, department, year, skills, interests, phone, email, and USN (a USN must be unique). You need a USN, college, and a phone number or email before you can post an idea or request to join; the site sends you to the Profile page until this is done. Connect GitHub under Profile, Connected accounts.
- Explore page: search box, filters (branch or course, project status, skills needed), and sorting. Each card shows team size, spots left, meeting place and time, and roles needed. "View Details" opens the project.
- Post an idea: "+ Post an Idea" has two steps. Step 1: title, description, branch restrictions. Step 2: category, status, technologies, roles needed, skills wanted, meeting place and time, team size (including you), and goal. The person who posts is the team lead.
- Join a team: open a project and click "Request to join". The owner sees your skills and contact details, can open your profile, then accepts or rejects. You get a notification. If rejected you can request again. You cannot request when the team is full. Members can leave from the project page.
- Owners can edit or delete their project, change its status (Planning, In Progress, Completed), and use "Set role" to give members roles.
- Team members can open each other's profiles with the "Profile" button on the team list. Owners can also open profiles of people waiting to join. A profile shows skills, interests, contact details, GitHub projects, and CampusLaunch projects.
- Dashboard: your projects, projects you joined, requests to approve, notifications, recommended projects (matched to your skills and interests), and recent activity.
- Admins can see statistics, manage students, and remove projects.
- If the first page load is slow, the server may be waking up. Wait about a minute and refresh.

Rules: Do not invent features. If you do not know, or the question is not about using this website, say so politely and suggest asking a project owner or the site admin. Never ask for passwords or personal details, and never claim to see anyone's account or data. Reply in the language the user writes in."""
_ai_client = None
_ai_hits = {}  # user id -> times of recent questions (limits cost and abuse)
_ai_day = {"d": "", "n": 0}


class ChatMsg(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=1000)


class AssistantIn(BaseModel):
    messages: list[ChatMsg] = Field(min_length=1, max_length=20)


def ai_allow(uid):
    now = time.time()
    hits = [t for t in _ai_hits.get(uid, []) if now - t < 3600]
    if len(hits) >= int(os.getenv("ASSISTANT_PER_HOUR", "20")):
        raise HTTPException(429, "You've asked a lot of questions. Please try again in a while.")
    today = time.strftime("%Y-%m-%d")
    if _ai_day["d"] != today:
        _ai_day.update(d=today, n=0)
    if _ai_day["n"] >= int(os.getenv("ASSISTANT_PER_DAY", "1000")):
        raise HTTPException(429, "The assistant has reached its daily limit. Please try again tomorrow.")
    hits.append(now); _ai_hits[uid] = hits; _ai_day["n"] += 1


# --- assistant helpers (choose the AI provider; free FAQ answers if the AI is unavailable) ---
def assistant_provider():
    p = os.getenv("ASSISTANT_PROVIDER", "").lower()
    if p == "groq" and os.getenv("GROQ_API_KEY"):
        return "groq"
    if p == "gemini" and os.getenv("GEMINI_API_KEY"):
        return "gemini"
    if p == "claude" and anthropic and os.getenv("ANTHROPIC_API_KEY"):
        return "claude"
    if p == "":
        if os.getenv("GROQ_API_KEY"):
            return "groq"
        if os.getenv("GEMINI_API_KEY"):
            return "gemini"
        if anthropic and os.getenv("ANTHROPIC_API_KEY"):
            return "claude"
    return "faq"


def ask_groq(msgs):
    model = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
    body = {
        "model": model,
        "messages": [{"role": "system", "content": ASSISTANT_SYSTEM}] + msgs,
        "max_tokens": 500,
    }
    r = httpx.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {os.environ['GROQ_API_KEY']}"},
        json=body,
        timeout=25,
    )
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"].strip()



def ask_gemini(msgs):
    model = os.getenv("GEMINI_MODEL","gemini-3.8-flash")  # copy the exact name from Google AI Studio if this one stops working
    if not re.fullmatch(r"[A-Za-z0-9._-]+", model):
        raise ValueError("bad GEMINI_MODEL")
    body = {"systemInstruction": {"parts": [{"text": ASSISTANT_SYSTEM}]},
            "contents": [{"role": "user" if m["role"] == "user" else "model", "parts": [{"text": m["content"]}]} for m in msgs],
            "generationConfig": {"maxOutputTokens": 1000}}
    r = httpx.post(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                   headers={"x-goog-api-key": os.environ["GEMINI_API_KEY"]}, json=body, timeout=25)
    r.raise_for_status()
    parts = ((r.json().get("candidates") or [{}])[0].get("content") or {}).get("parts") or []
    return "".join(p.get("text", "") for p in parts).strip()


def ask_claude(msgs):
    global _ai_client
    if _ai_client is None:
        _ai_client = anthropic.Anthropic(timeout=25, max_retries=1)  # reads ANTHROPIC_API_KEY from the environment
    r = _ai_client.messages.create(model=os.getenv("ASSISTANT_MODEL", "claude-3-5-haiku-latest"), max_tokens=500, system=ASSISTANT_SYSTEM, messages=msgs)
    if r.stop_reason == "refusal":
        return "Sorry, I can't help with that. I can answer questions about using CampusLaunch."
    return "".join(b.text for b in r.content if b.type == "text").strip()


FAQ = [
    (("password", "forgot", "reset", "locked out"), "There is no password reset yet. Ask the site admin to delete your account, then register again."),
    (("sign up", "register", "create account", "new account"), "To sign up, click Create an account and enter your name, college, USN, password, and a phone number or email. You can also continue with GitHub."),
    (("sign in", "log in", "login", "remember"), "Sign in with your USN and password, or use Continue with GitHub. Tick Remember me to stay signed in longer. Demo Mode lets you look around without an account."),
    (("post", "idea", "pitch", "create project", "new project"), "To post an idea:\n1. Click + Post an Idea.\n2. Step 1: title, description, branch restrictions.\n3. Step 2: category, status, technologies, roles needed, skills, meeting place and time, team size.\nYou need your USN, college, and a phone number or email in your Profile first."),
    (("join", "request", "apply", "team full"), "To join a team:\n1. Open Explore and click View Details on a project.\n2. Click Request to join.\n3. The owner sees your skills and contact details, then accepts or rejects. You get a notification. You cannot request when the team is full."),
    (("accept", "reject", "approve", "owner", "leader"), "Owners see join requests on the Dashboard. Use Profile to check the applicant's skills, contact details, and GitHub work, then click Accept or Reject. The student gets a notification."),
    (("profile", "usn", "edit", "skills", "interests", "phone", "email", "contact"), "Open Profile from the top menu to edit your name, college, department, year, USN, phone, email, skills, and interests. You need a USN, college, and a phone number or email before you can post or join."),
    (("github", "connect", "google", "linkedin", "social"), "Go to Profile, then Connected accounts, and click Connect next to GitHub. Teammates can then see your public GitHub projects. Google or LinkedIn buttons appear only if the site has them enabled."),
    (("dashboard", "notification", "recommend", "activity"), "The Dashboard shows your projects, projects you joined, requests waiting for you, notifications, recommended projects matched to your skills, and recent activity. Add skills in your Profile for better recommendations."),
    (("role", "assign", "responsibility"), "Project owners can open their project and click Set role next to a team member to assign a role such as Frontend or Designer."),
    (("leave", "quit"), "Open the project and click Leave project. Owners cannot leave; they can delete the project instead."),
    (("delete", "status", "planning", "completed", "edit project"), "Owners can open their project to edit it, change its status (Planning, In Progress, Completed), or delete it."),
    (("filter", "search", "find", "explore", "sort"), "On Explore, use the search box at the top, and the Filters panel for branch or course, project status, and skills. Use Sort by to reorder."),
    (("admin",), "Admins can see statistics, manage students, and remove projects from the Admin page."),
    (("slow", "loading", "wake", "not loading", "error", "cannot reach", "can't reach"), "If the site is slow or shows a connection error, the server may be waking up. Wait about a minute and refresh the page."),
]


def faq_answer(question):
    q, best, top = question.lower(), None, 0
    for keys, ans in FAQ:
        n = sum(k in q for k in keys)
        if n > top:
            best, top = ans, n
    return best or "I'm not sure about that. You can ask a project owner or the site admin. I can help with posting ideas, joining teams, your profile, and signing in."


def startup_notes():
    if assistant_provider() == "gemini":
        print("=" * 72, "\nREMINDER: the AI assistant uses a FREE-TIER Gemini key (for development only).\n"
              "Before handing over to the college, replace it with the college's own key,\nor change ASSISTANT_PROVIDER. See README.md, 'Before handover'.\n" + "=" * 72, flush=True)
# --- end assistant helpers ---


@app.post("/assistant")
def assistant(d: AssistantIn, creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer)):
    uid = read_token(creds.credentials) if creds else None  # token check only: no database connection is held while the AI answers
    if not uid:
        raise HTTPException(401, "Please sign in")
    msgs = [{"role": m.role, "content": m.content} for m in d.messages][-8:]
    while msgs and msgs[0]["role"] != "user":
        msgs.pop(0)
    if not msgs or msgs[-1]["role"] != "user":
        raise HTTPException(400, "Send a question to the assistant.")
    ai_allow(uid)
    provider, reply = assistant_provider(), ""
    print("Provider used:", provider, flush=True)
    try:
        if provider == "groq":
            reply = ask_groq(msgs)
        elif provider == "gemini":
            reply = ask_gemini(msgs)
        elif provider == "claude":
            reply = ask_claude(msgs)
    except httpx.HTTPStatusError as e:
        print("Assistant HTTP error:", provider, e.response.status_code, e.response.text[:500], flush=True)
    except Exception as e:
        print("Assistant error:", provider, type(e).__name__, str(e)[:300], flush=True)

    return {"reply": reply or faq_answer(msgs[-1]["content"])}  # free FAQ answer if the AI is off, out of quota, or failed
