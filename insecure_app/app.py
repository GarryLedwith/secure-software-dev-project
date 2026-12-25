# StockDrop v1.0 - insecure baseline: app.py
#
# All the routes, the SQL, the password check and the file
# handling are in this module and each one of the flaws is
# tagged with its threat ID that corresponds to the threat model. 
#
# Threats in this file                                         
#   TH1 Spoofing (A07 Authentication Failures)                 
#       No password rule, unlimited login attempts, and the session cookie is
#       a plain user ID with no signing, expiry or cookie flags.
#   TH2 Tampering (A05 Injection)                              
#       SQL built with f-strings from form fields and URL values.
#   TH3 Repudiation (A09 Security Logging & Alerting Failures) 
#       No security event is logged anywhere.
#   TH4 Information disclosure (A04 Cryptographic Failures)    
#       PII and passwords written to the database in clear text.
#   TH5 Information disclosure (A02 Security Misconfiguration)
#       Stack traces sent to the browser; messages reveal which emails hold
#       accounts.
#   TH6 Elevation of privilege (A01 Broken Access Control)     
#       Files listed, downloaded and deleted with no ownership check.
#   TH7 Tampering (A01 Broken Access Control)                 
#       Any file type and size accepted; the raw filename becomes the path.
#
# Entry points (E1-E8) and Exit points (Ex1-Ex5) are from the threat model document.
import os
import sqlite3
import traceback
from contextlib import asynccontextmanager

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import config
import db


# ===== App setup =====

# Builds the schema and seeds the admin account when the app starts.
@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init()
    yield

# TH5: debug=True makes FastAPI render stack traces in the browser.
app = FastAPI(debug=config.DEBUG, lifespan=lifespan)

templates = Jinja2Templates(directory="templates")


# TH7: the upload directory is inside static/, which is mounted below. Every
# uploaded file can be fetched at /static/uploads/<name> without logging in.
# This also breaks dependency D2 (uploads outside the web root, never served
# statically).
os.makedirs(config.UPLOAD_DIR, exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")


# ===== Helpers =====

# Returns a connection to the SQLite database
def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# TH1 (E8): the session is whatever number the "user_id" cookie holds. It is
# not signed and not stored server-side and it never expires, so anyone can set
# user_id=1 in their browser and become the admin.
def current_user_id(request: Request):
    return request.cookies.get("user_id")


# Renders a template with the given context.
def render(request: Request, name: str, status_code: int = 200, **ctx) -> HTMLResponse:
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


# ===== Error handling =====

# TH5 (EX2): the full traceback (SQL text, file paths, submitted values) is
# sent to the browser. While DEBUG is True (see config.py), Starlette's own debug page is
# shown instead of this handler
@app.exception_handler(Exception)
async def show_trace(request: Request, exc: Exception) -> HTMLResponse:
    return render(request, "error.html", status_code=500, trace=traceback.format_exc())


# ===== Routes =====

# Home page: /files if the cookie is present, otherwise /login.
@app.get("/")
def index(request: Request):
    if current_user_id(request):
        return RedirectResponse(url="/files")
    return RedirectResponse(url="/login")


# ===== Register  =====

@app.get("/register", response_class=HTMLResponse)
def register_form(request: Request):
    return render(request, "register.html")


@app.post("/register")
def register(
    request: Request,
    email: str = Form(...),
    name: str = Form(...),
    phone: str = Form(...),
    password: str = Form(...),
):
    # TH2: the submitted email is formatted straight into the SQL text.
    sql = f"SELECT * FROM users WHERE email = '{email}'"
    conn = get_conn()
    row = conn.execute(sql).fetchone()

    # TH5 (EX1): tells the visitor that this exact email already has an account.
    if row is not None:
        conn.close()
        return render(request, "registered.html", email=email)

    # TH1: no password length rule and no input validation of any field.
    # TH2: all four form fields are formatted into the INSERT.
    # TH4: email, name, phone and password are stored in clear text.
    # TH3: the new account is not logged.
    sql = f"""INSERT INTO users (email, name, phone, password)
              VALUES ('{email}', '{name}', '{phone}', '{password}')"""
    conn.execute(sql)
    conn.commit()
    conn.close()

    # 303 so the browser follows with a GET 
    return RedirectResponse(url="/login", status_code=303)


# ===== Login  ======

@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return render(request, "login.html")


@app.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
):
    # TH1: unlimited attempts with no delay, no counter or no lockout.
    # TH3: both failed and successful logins are not logged.
    conn = get_conn()

    # TH2: the submitted email is formatted straight into the SQL text.
    # TH5 (EX1): the email is looked up on its own first, so the page can say
    # "No such user" or "Wrong password". 
    sql = f"SELECT * FROM users WHERE email = '{email}'"
    user = conn.execute(sql).fetchone()
    if user is None:
        conn.close()
        return render(request, "login.html", error="No such user", email=email)

    # TH2: email and password are formatted into the query, so
    # ' OR '1'='1 in the password field logs in without the password.
    # TH1, TH4: the password is compared as plain text inside the query.
    sql = f"SELECT * FROM users WHERE email = '{email}' AND password = '{password}'"
    row = conn.execute(sql).fetchone()
    conn.close()
    if row is None:
        return render(request, "login.html", error="Wrong password", email=email)

    # TH1 (E8): the cookie value is the user's integer ID. It is not signed,
    # and has no expiry 
    response = RedirectResponse(url="/files", status_code=303)
    response.set_cookie(key="user_id", value=str(row[0]))
    return response


# ===== Logout  ======

@app.get("/logout")
def logout():
    # TH1: there is no server-side session to end; this only asks the browser
    # to drop the cookie, and the same user ID stays valid forever.
    # Logout is also a GET, where the threat model's E3 is a POST. Any page
    # can trigger it with a link or image 
    response = RedirectResponse(url="/login")
    response.delete_cookie("user_id")
    return response


# ===== File list  =====

@app.get("/files", response_class=HTMLResponse)
def list_files(request: Request):
    if not current_user_id(request):
        return RedirectResponse(url="/login")

    # TH6 (EX3): selects every row in files with no owner filter, so each user
    # sees everyone's files and their IDs.
    conn = get_conn()
    rows = conn.execute("SELECT * FROM files").fetchall()
    conn.close()

   
    return render(request, "files.html", files=rows)


# ===== Upload  ======

@app.post("/upload")
def upload(
    request: Request,
    file: UploadFile = File(...),
):
    # No CSRF token on the upload form
    user_id = current_user_id(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=303)

    # TH7: the whole body is read into memory with no size limit. Any file
    # type is accepted and the content is never checked.
    data = file.file.read()

    # TH7: the client's filename is joined to the upload directory as-is, so a
    # name containing ../ writes outside UPLOAD_DIR and can overwrite
    # application files.
    path = os.path.join(config.UPLOAD_DIR, file.filename)
    with open(path, "wb") as f:
        f.write(data)

    # TH7: the client-supplied Content-Type is trusted and stored.
    # TH3: the upload is not logged.
    # (This INSERT does use ? placeholders; the path is the problem here.)
    conn = get_conn()
    conn.execute(
        "INSERT INTO files (owner, filename, path, content_type) VALUES (?, ?, ?, ?)",
        (user_id, file.filename, path, file.content_type),
    )
    conn.commit()
    conn.close()
    return RedirectResponse(url="/files", status_code=303)


# ===== Download =====

@app.get("/files/{file_id}")
def download(request: Request, file_id: str):
    if not current_user_id(request):
        return RedirectResponse(url="/login")

    # TH6: looked up by ID only, with no ownership check. IDs are sequential
    # integers, so any logged-in user can count through everyone's files.
    # TH2: file_id is an untyped string from the URL, formatted into the SQL.
    # TH3: the download is also not logged.
    sql = f"SELECT * FROM files WHERE id = {file_id}"
    conn = get_conn()
    row = conn.execute(sql).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(row["path"], filename=row["filename"])


# ===== Delete =====

# The threat model's E7 is DELETE /files/{file_id}. Here it is a GET, so
# following a link deletes a file without the user intending it (CSRF). 
@app.get("/delete/{file_id}")
def delete(request: Request, file_id: str):
    if not current_user_id(request):
        return RedirectResponse(url="/login")

    # TH6: no ownership or role check - any logged-in user can delete any file.
    # TH2: file_id is formatted into both the SELECT and the DELETE.
    # TH3: the deletion is not logged, so the user can later deny it.
    conn = get_conn()
    row = conn.execute(f"SELECT * FROM files WHERE id = {file_id}").fetchone()
    if row is not None:
        # TH7: removes whatever path the upload stored, including one outside
        # UPLOAD_DIR.
        if os.path.exists(row["path"]):
            os.remove(row["path"])
        conn.execute(f"DELETE FROM files WHERE id = {file_id}")
        conn.commit()
    conn.close()
    return RedirectResponse(url="/files")
