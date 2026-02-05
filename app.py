from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

# --- CONFIGURATION ---
app = Flask(__name__)
app.config['SECRET_KEY'] = 'mysecretkey' 
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///techdesk.db'
db = SQLAlchemy(app)

# --- LOGIN MANAGER ---
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# --- MODELS ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(150), nullable=False)
    role = db.Column(db.String(50), nullable=False) 
    tickets = db.relationship('Ticket', backref='author', lazy=True)

class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    priority = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(20), default='Open')
    date_posted = db.Column(db.DateTime, default=datetime.utcnow)
    resolved_by = db.Column(db.String(150), nullable=True) 
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# --- ROUTES ---

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        
        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            flash('Login failed. Check details.')
            
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        role = request.form.get('role') # Will be 'employee' from hidden field

        if User.query.filter_by(username=username).first():
            flash('Username already exists.')
            return redirect(url_for('register'))

        hashed_pw = generate_password_hash(password, method='pbkdf2:sha256')
        new_user = User(username=username, password=hashed_pw, role=role)
        db.session.add(new_user)
        db.session.commit()
        flash('Account created! Please log in.')
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/dashboard')
@login_required
def dashboard():
    if current_user.role == 'admin':
        tickets = Ticket.query.all()
        users = User.query.all() 
        return render_template('dashboard_admin.html', tickets=tickets, users=users)
    else:
        tickets = Ticket.query.filter_by(user_id=current_user.id).all()
        return render_template('dashboard_employee.html', tickets=tickets)

@app.route('/create_ticket', methods=['GET', 'POST'])
@login_required
def create_ticket():
    if request.method == 'POST':
        title = request.form.get('title')
        desc = request.form.get('description')
        priority = request.form.get('priority')
        
        new_ticket = Ticket(title=title, description=desc, priority=priority, author=current_user)
        db.session.add(new_ticket)
        db.session.commit()
        return redirect(url_for('dashboard'))
    
    return render_template('create_ticket.html')

@app.route('/resolve_ticket/<int:ticket_id>')
@login_required
def resolve_ticket(ticket_id):
    if current_user.role != 'admin':
        return redirect(url_for('dashboard'))

    ticket = Ticket.query.get_or_404(ticket_id)
    ticket.status = 'Resolved'
    ticket.resolved_by = current_user.username
    db.session.commit()
    return redirect(url_for('dashboard'))

@app.route('/delete_user/<int:user_id>')
@login_required
def delete_user(user_id):
    if current_user.role != 'admin':
        return redirect(url_for('dashboard'))
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("Cannot delete yourself.")
        return redirect(url_for('dashboard'))
    
    Ticket.query.filter_by(user_id=user.id).delete()
    db.session.delete(user)
    db.session.commit()
    flash(f'User {user.username} deleted.')
    return redirect(url_for('dashboard'))

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

# --- HARD RESET ROUTE (Use this once!) ---
@app.route('/hard_reset')
def hard_reset():
    with app.app_context():
        db.drop_all()
        db.create_all()
        
        # Admin
        admin_pw = generate_password_hash('admin123', method='pbkdf2:sha256')
        admin = User(username='admin', password=admin_pw, role='admin')
        db.session.add(admin)

        # Employee
        emp_pw = generate_password_hash('employee123', method='pbkdf2:sha256')
        employee = User(username='john_doe', password=emp_pw, role='employee')
        db.session.add(employee)
        
        db.session.commit()
        return "System Reset Complete! Login: admin/admin123 or john_doe/employee123"

if __name__ == '__main__':
    app.run(debug=True) 