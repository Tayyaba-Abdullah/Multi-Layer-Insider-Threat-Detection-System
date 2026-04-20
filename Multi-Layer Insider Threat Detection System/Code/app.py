from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import os, sqlite3, shutil, hashlib
from datetime import datetime

app = Flask(__name__)
app.secret_key = "debugging_company_full_access_2026"

DATABASE = "cyber_project.db"
ADMINS = {"Admin": "123", "Debugging": "tayyaba", "Sir_Huzaifa": "q1w2e3r4"}
BASE_DIRS = ["Admin_Files", "User_Files"]
REGISTER_CODE = "DE5ADM"

# Track failed login attempts
failed_attempts = {}

def init_db():
    conn = sqlite3.connect(DATABASE)
    conn.execute('''CREATE TABLE IF NOT EXISTS alerts 
                    (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                     timestamp TEXT, user TEXT, type TEXT, 
                     description TEXT, severity TEXT, status TEXT DEFAULT 'Active')''')
    conn.execute('''CREATE TABLE IF NOT EXISTS users
                    (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     emp_id TEXT UNIQUE,
                     first_name TEXT, last_name TEXT,
                     phone TEXT, email TEXT,
                     password TEXT,
                     status TEXT DEFAULT 'pending')''')
    conn.execute('''CREATE TABLE IF NOT EXISTS file_hashes
                    (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     filepath TEXT UNIQUE,
                     hash_value TEXT,
                     last_verified TEXT)''')
    conn.commit()
    conn.close()

def save_alert(user, a_type, desc, sev):
    conn = sqlite3.connect(DATABASE)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("INSERT INTO alerts (timestamp, user, type, description, severity, status) VALUES (?, ?, ?, ?, ?, ?)",
                (now, user, a_type, desc, sev, "Active"))
    conn.commit()
    conn.close()

def calculate_file_hash(filepath):
    try:
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except:
        return None

def store_file_hash(filepath):
    hash_value = calculate_file_hash(filepath)
    if hash_value:
        conn = sqlite3.connect(DATABASE)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("INSERT OR REPLACE INTO file_hashes (filepath, hash_value, last_verified) VALUES (?, ?, ?)",
                    (filepath, hash_value, now))
        conn.commit()
        conn.close()
        return True
    return False

def verify_file_integrity(filepath):
    conn = sqlite3.connect(DATABASE)
    result = conn.execute("SELECT hash_value FROM file_hashes WHERE filepath = ?", (filepath,)).fetchone()
    conn.close()
    
    if not result:
        store_file_hash(filepath)
        return True, "No previous hash - stored current"
    
    current_hash = calculate_file_hash(filepath)
    if current_hash is None:
        return False, "Cannot read file"
    
    if current_hash == result[0]:
        return True, "Integrity verified"
    else:
        return False, "INTEGRITY VIOLATION: File has been modified!"

def get_file_type(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            first_line = f.readline().strip()
        if first_line.startswith("Security:"):
            return first_line.replace("Security:", "").strip()
    except:
        pass
    return "Normal"

def get_folder_type(path):
    meta = os.path.join(path, ".meta")
    try:
        with open(meta, 'r') as f:
            return f.read().strip()
    except:
        return "System" if path in BASE_DIRS else "Protected"

def get_all_files(base_dirs):
    all_files = []
    for base in base_dirs:
        if os.path.exists(base):
            for root, dirs, files in os.walk(base):
                dirs[:] = [d for d in dirs if not d.startswith('.')]
                for file in files:
                    if file.endswith('.txt'):
                        full_path = os.path.join(root, file)
                        all_files.append(str(full_path).replace("\\", "/"))
    return all_files

def generate_emp_id(conn):
    row = conn.execute("SELECT emp_id FROM users WHERE emp_id LIKE 'DE5EMP%' ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return "DE5EMP01"
    last_num = int(row[0].replace("DE5EMP", ""))
    return f"DE5EMP{str(last_num + 1).zfill(2)}"

def is_unusual_time():
    current_hour = datetime.now().hour
    return current_hour >= 22 or current_hour <= 6

@app.route('/')
def index(): 
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    u, p, role = request.form.get('username'), request.form.get('password'), request.form.get('role')
    
    if role == 'admin' and u in ADMINS and ADMINS[u] == p:
        session['user'], session['role'] = u, 'admin'
        save_alert(u, "Login", "Admin logged in successfully", "LOW")
        return redirect(url_for('dashboard', tab='welcome'))
    
    if role == 'user':
        conn = sqlite3.connect(DATABASE)
        user = conn.execute("SELECT * FROM users WHERE email=? AND password=?", (u, p)).fetchone()
        conn.close()
        
        if user:
            if is_unusual_time():
                save_alert(user[1] or u, "Unusual Login Time", 
                          f"Login at unusual hour: {datetime.now().strftime('%H:%M')}", "MEDIUM")
            
            if user[7] == 'pending':
                session['user'], session['role'], session['status'] = user[1] or str(user[0]), 'user', 'pending'
                save_alert(session['user'], "Login Attempt", "Pending user tried to login", "LOW")
                return redirect(url_for('pending'))
            elif user[7] == 'approved':
                session['user'], session['role'] = user[1], 'user'
                if u in failed_attempts:
                    del failed_attempts[u]
                save_alert(session['user'], "Login", "User logged in successfully", "LOW")
                return redirect(url_for('user_dashboard'))
        else:
            if u not in failed_attempts:
                failed_attempts[u] = 0
            failed_attempts[u] += 1
            
            if failed_attempts[u] >= 3:
                save_alert("SYSTEM", "Multiple Failed Logins", 
                          f"User {u} has {failed_attempts[u]} failed attempts", "HIGH")
            
            save_alert("SYSTEM", "Failed Login", f"Failed login attempt for user: {u}", "MEDIUM")
        
        return "<h3>Access Denied! Invalid credentials.</h3>"
    
    return "<h3>Access Denied!</h3>"

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        code = request.form.get('code', '').strip()
        if code != REGISTER_CODE:
            return render_template('register.html', error="Invalid registration code!")
        first = request.form.get('first_name', '').strip()
        last  = request.form.get('last_name', '').strip()
        phone = request.form.get('phone', '').strip()
        email = request.form.get('email', '').strip()
        pwd   = request.form.get('password', '').strip()
        try:
            conn = sqlite3.connect(DATABASE)
            conn.execute("INSERT INTO users (first_name, last_name, phone, email, password, status) VALUES (?,?,?,?,?,?)",
                        (first, last, phone, email, pwd, 'pending'))
            conn.commit()
            conn.close()
            save_alert(email, "User Registration", f"New user registered: {first} {last}", "LOW")
            return render_template('pending.html')
        except sqlite3.IntegrityError:
            return render_template('register.html', error="Email already registered!")
    return render_template('register.html', error=None)

@app.route('/pending')
def pending():
    return render_template('pending.html')

@app.route('/user_dashboard')
def user_dashboard():
    if 'role' not in session or session['role'] != 'user':
        return redirect(url_for('index'))
    tab = request.args.get('tab', 'welcome')
    folder = request.args.get('folder', '')

    conn = sqlite3.connect(DATABASE)
    user_info = conn.execute("SELECT * FROM users WHERE emp_id=?", (session['user'],)).fetchone()
    conn.close()

    items = []
    
    if tab == 'cloud':
        # Show files from both Admin_Files (non-confidential only) and User_Files
        all_items = []
        
        # Add User_Files content
        user_base = folder if folder and os.path.exists(folder) else 'User_Files'
        if os.path.exists(user_base):
            for i in os.listdir(user_base):
                if not i.startswith('.'):
                    full = os.path.join(user_base, i)
                    is_dir = os.path.isdir(full)
                    item_type = get_folder_type(full) if is_dir else get_file_type(full)
                    if not is_dir and item_type == 'Confidential':
                        continue
                    all_items.append({
                        "name": i,
                        "type": item_type,
                        "is_dir": is_dir,
                        "path": full
                    })
        
        # Add Admin_Files content (only non-confidential)
        admin_base = 'Admin_Files'
        if os.path.exists(admin_base):
            for i in os.listdir(admin_base):
                if not i.startswith('.'):
                    full = os.path.join(admin_base, i)
                    is_dir = os.path.isdir(full)
                    item_type = get_folder_type(full) if is_dir else get_file_type(full)
                    if not is_dir and item_type == 'Confidential':
                        continue
                    if is_dir and item_type == 'System':
                        continue
                    all_items.append({
                        "name": i,
                        "type": item_type,
                        "is_dir": is_dir,
                        "path": full
                    })
        
        # Remove duplicates
        seen = set()
        for item in all_items:
            if item["name"] not in seen:
                seen.add(item["name"])
                items.append(item)
        
    elif tab == 'makefile' or tab == 'makefolder' or tab == 'ai' or tab == 'request' or tab == 'profile' or tab == 'welcome':
        items = []
    else:
        # Original files tab
        base = folder if folder and os.path.exists(folder) else 'User_Files'
        if os.path.exists(base):
            for i in os.listdir(base):
                if not i.startswith('.'):
                    full = os.path.join(base, i)
                    if os.path.isfile(full):
                        item_type = get_file_type(full)
                        if item_type == 'Confidential':
                            continue
                    else:
                        item_type = get_folder_type(full)
                    items.append({"name": i, "type": item_type})

    return render_template('user_dashboard.html',
                           emp_id=session['user'],
                           user_info=user_info,
                           tab=tab,
                           items=items,
                           current_folder=folder)

@app.route('/log_prompt', methods=['POST'])
def log_prompt():
    if 'role' not in session: return jsonify({'error': 'Unauthorized'}), 401
    data = request.get_json()
    prompt = data.get('prompt', '')
    flagged = data.get('flagged', False)
    if flagged:
        save_alert(session['user'], "AI Prompt Monitoring",
                  f"Suspicious prompt: {prompt[:80]}", "HIGH")
    else:
        save_alert(session['user'], "AI Prompt Monitoring",
                  f"Prompt submitted: {prompt[:80]}", "LOW")
    return jsonify({'status': 'logged'})

@app.route('/submit_request', methods=['POST'])
def submit_request():
    if 'role' not in session or session['role'] != 'user':
        return redirect(url_for('index'))
    req_type = request.form.get('req_type')
    message  = request.form.get('message', '')
    save_alert(session['user'], f"User Request: {req_type}",
              f"{message[:100]}", "LOW")
    return redirect(url_for('user_dashboard', tab='request'))

@app.route('/user_create_file', methods=['POST'])
def user_create_file():
    if 'role' not in session or session['role'] != 'user':
        return redirect(url_for('index'))
    
    filename = request.form.get('filename', '').strip()
    content = request.form.get('content', '')
    target = request.form.get('target', '')
    custom_target = request.form.get('custom_target', '').strip()
    
    if not filename:
        return redirect(url_for('user_dashboard', tab='makefile'))
    
    if custom_target:
        target_path = custom_target
    elif target:
        target_path = target
    else:
        target_path = "User_Files"
    
    if not target_path.startswith('User_Files'):
        target_path = "User_Files/" + target_path.lstrip('/')
    
    if not os.path.exists(target_path):
        os.makedirs(target_path)
    
    filepath = os.path.join(target_path, f"{filename}.txt")
    
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(f"Security: Normal\n---\n{content}")
    
    store_file_hash(filepath)
    save_alert(session['user'], "File Created", f"User created file: {filepath}", "LOW")
    
    return redirect(url_for('user_dashboard', tab='cloud'))

@app.route('/user_create_folder', methods=['POST'])
def user_create_folder():
    if 'role' not in session or session['role'] != 'user':
        return redirect(url_for('index'))
    
    foldername = request.form.get('foldername', '').strip()
    parent = request.form.get('parent', '')
    custom_parent = request.form.get('custom_parent', '').strip()
    
    if not foldername:
        return redirect(url_for('user_dashboard', tab='makefolder'))
    
    if custom_parent:
        parent_path = custom_parent
    elif parent:
        parent_path = parent
    else:
        parent_path = "User_Files"
    
    if not parent_path.startswith('User_Files'):
        parent_path = "User_Files/" + parent_path.lstrip('/')
    
    folderpath = os.path.join(parent_path, foldername)
    
    if not os.path.exists(folderpath):
        os.makedirs(folderpath)
        with open(os.path.join(folderpath, ".meta"), 'w') as f:
            f.write("General")
        save_alert(session['user'], "Folder Created", f"User created folder: {folderpath}", "LOW")
    else:
        save_alert(session['user'], "Folder Creation Failed", f"Folder already exists: {folderpath}", "MEDIUM")
    
    return redirect(url_for('user_dashboard', tab='cloud'))

@app.route('/dashboard')
def dashboard():
    if 'role' not in session: return redirect(url_for('index'))
    tab = request.args.get('tab', 'welcome')
    folder = request.args.get('folder', '')

    raw_items = os.listdir(folder) if folder and os.path.exists(folder) else BASE_DIRS

    items = []
    for item in raw_items:
        full = os.path.join(folder, item) if folder else item
        if item.startswith('.'): continue
        if os.path.isfile(full):
            item_type = get_file_type(full)
        else:
            item_type = "System" if item in BASE_DIRS else get_folder_type(full)
        items.append({"name": item, "type": item_type})

    all_files = get_all_files(BASE_DIRS)

    conn = sqlite3.connect(DATABASE)
    alerts = conn.execute('SELECT * FROM alerts ORDER BY id DESC').fetchall()
    pending_users = conn.execute("SELECT * FROM users WHERE status='pending' ORDER BY id DESC").fetchall()
    approved_users = conn.execute("SELECT * FROM users WHERE status='approved' ORDER BY id ASC").fetchall()
    conn.close()

    return render_template('dashboard.html', admin=session['user'], tab=tab,
                           items=items, current_folder=folder, alerts=alerts,
                           all_files=all_files, pending_users=pending_users,
                           approved_users=approved_users)

@app.route('/approve_user/<int:user_id>')
def approve_user(user_id):
    if 'role' not in session or session['role'] != 'admin':
        return redirect(url_for('index'))
    conn = sqlite3.connect(DATABASE)
    emp_id = generate_emp_id(conn)
    conn.execute("UPDATE users SET status='approved', emp_id=? WHERE id=?", (emp_id, user_id))
    conn.commit()
    conn.close()
    save_alert(session['user'], "User Approved", f"New employee approved: {emp_id}", "LOW")
    return redirect(url_for('dashboard', tab='users'))

@app.route('/get_user/<int:user_id>')
def get_user(user_id):
    if 'role' not in session: return jsonify({'error': 'Unauthorized'}), 401
    conn = sqlite3.connect(DATABASE)
    u = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    if not u:
        return jsonify({'error': 'Not found'}), 404
    return jsonify({
        'id': u[0], 'emp_id': u[1], 'first_name': u[2], 'last_name': u[3],
        'phone': u[4], 'email': u[5], 'status': u[7]
    })

@app.route('/update_user', methods=['POST'])
def update_user():
    if 'role' not in session or session['role'] != 'admin':
        return redirect(url_for('index'))
    uid   = request.form.get('user_id')
    first = request.form.get('first_name', '').strip()
    last  = request.form.get('last_name', '').strip()
    phone = request.form.get('phone', '').strip()
    email = request.form.get('email', '').strip()
    conn = sqlite3.connect(DATABASE)
    conn.execute("UPDATE users SET first_name=?, last_name=?, phone=?, email=? WHERE id=?",
                (first, last, phone, email, uid))
    conn.commit()
    conn.close()
    save_alert(session['user'], "User Updated", f"User ID {uid} info updated", "LOW")
    return redirect(url_for('dashboard', tab='users'))

@app.route('/reset_user_password', methods=['POST'])
def reset_user_password():
    if 'role' not in session or session['role'] != 'admin':
        return redirect(url_for('index'))
    
    user_id = request.form.get('user_id')
    new_password = request.form.get('new_password', '').strip()
    
    if not new_password or len(new_password) < 3:
        save_alert(session['user'], "Password Reset Failed", 
                  f"Attempted to reset password for user ID {user_id} - Password too short", "MEDIUM")
        return redirect(url_for('dashboard', tab='users'))
    
    conn = sqlite3.connect(DATABASE)
    conn.execute("UPDATE users SET password = ? WHERE id = ?", (new_password, user_id))
    conn.commit()
    conn.close()
    
    save_alert(session['user'], "Password Reset", 
              f"Password reset for user ID {user_id}", "MEDIUM")
    
    return redirect(url_for('dashboard', tab='users'))

@app.route('/get_file_content')
def get_file_content():
    if 'role' not in session: return jsonify({'error': 'Unauthorized'}), 401
    filepath = request.args.get('path', '').replace("\\", "/")
    
    if not (filepath.startswith('Admin_Files') or filepath.startswith('User_Files')):
        save_alert(session['user'], "Privilege Misuse",
                  f"Attempted to access restricted path: {filepath}", "HIGH")
        return jsonify({'error': 'Access Denied'}), 403
    
    if session.get('role') == 'user':
        file_type = get_file_type(filepath)
        if file_type == 'Confidential':
            save_alert(session['user'], "Privilege Misuse",
                      f"User attempted to access Confidential file: {filepath}", "HIGH")
            return jsonify({'error': 'Access Denied: Confidential file requires admin privileges'}), 403
    
    integrity_ok, message = verify_file_integrity(filepath)
    if not integrity_ok:
        save_alert(session['user'], "File Integrity Violation",
                  f"{message} - File: {filepath}", "HIGH")
    
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        content = ''.join(lines[2:]) if len(lines) > 2 else ''
        security = lines[0].replace("Security:", "").strip() if lines else "Normal"
        return jsonify({'content': content, 'security': security, 'integrity_ok': integrity_ok})
    except:
        return jsonify({'error': 'File not found'}), 404

@app.route('/create_asset', methods=['POST'])
def create_asset():
    if 'role' in session and session['role'] == 'admin':
        asset_type = request.form.get('asset_type')
        name       = request.form.get('name', '').strip()
        target     = request.form.get('target', '').strip() or "Admin_Files"
        level      = request.form.get('level')
        if not name: return redirect(url_for('dashboard', tab='makefile'))
        if not os.path.exists(target): os.makedirs(target)
        full_path = os.path.join(target, name)
        try:
            if asset_type == 'file':
                filepath = f"{full_path}.txt"
                with open(filepath, "w", encoding='utf-8') as f:
                    f.write(f"Security: {level}\n---\n{request.form.get('content', '')}")
                store_file_hash(filepath)
                save_alert(session['user'], "Asset Creation", f"File: {name}.txt in {target}", "LOW")
            else:
                if not os.path.exists(full_path):
                    os.makedirs(full_path)
                    with open(os.path.join(full_path, ".meta"), 'w') as f:
                        f.write(level)
                    save_alert(session['user'], "Asset Creation", f"Folder: {name} in {target}", "LOW")
            return redirect(url_for('dashboard', tab='data', folder=target))
        except Exception as e:
            return f"Error: {e}"
    return redirect(url_for('index'))

@app.route('/modify_file', methods=['POST'])
def modify_file():
    if 'role' in session and session['role'] == 'admin':
        filepath = request.form.get('filepath', '').strip().replace("\\", "/")
        content  = request.form.get('content', '')
        
        if not (filepath.startswith('Admin_Files') or filepath.startswith('User_Files')):
            save_alert(session['user'], "Privilege Misuse",
                      f"Attempted to modify restricted path: {filepath}", "HIGH")
            return redirect(url_for('dashboard', tab='alerts'))
        
        file_type = get_file_type(filepath)
        if file_type == 'Read-Only':
            save_alert(session['user'], "Privilege Misuse",
                      f"Attempted to modify Read-Only file: {filepath}", "HIGH")
            return redirect(url_for('dashboard', tab='alerts'))
        
        if os.path.exists(filepath) and os.path.isfile(filepath):
            integrity_ok, message = verify_file_integrity(filepath)
            if not integrity_ok:
                save_alert(session['user'], "File Integrity Violation",
                          f"Before modification: {message} - File: {filepath}", "CRITICAL")
            
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    first_line = f.readline().strip()
                    second_line = f.readline().strip()
            except:
                first_line = "Security: Normal"
                second_line = "---"
            
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(f"{first_line}\n{second_line}\n{content}")
            
            store_file_hash(filepath)
            save_alert(session['user'], "File Modified", f"File modified: {filepath}", "MEDIUM")
            return redirect(url_for('dashboard', tab='data'))
        else:
            return f"<h3>File not found: {filepath}</h3>"
    return redirect(url_for('index'))

@app.route('/delete_item')
def delete_item():
    if 'role' not in session or session['role'] != 'admin':
        return redirect(url_for('index'))
    path = request.args.get('path')
    if path and path not in BASE_DIRS and os.path.exists(path):
        if os.path.isfile(path):
            conn = sqlite3.connect(DATABASE)
            conn.execute("DELETE FROM file_hashes WHERE filepath = ?", (path,))
            conn.commit()
            conn.close()
        if os.path.isdir(path): 
            shutil.rmtree(path)
        else: 
            os.remove(path)
        save_alert(session['user'], "Asset Deleted", f"Deleted: {path}", "LOW")
    return redirect(url_for('dashboard', tab='data'))

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True)