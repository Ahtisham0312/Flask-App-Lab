from flask import Flask, render_template, redirect, url_for, flash, request
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_wtf import FlaskForm
from wtforms import (
    StringField, PasswordField, SubmitField, TextAreaField,
    BooleanField, SelectField
)
from wtforms.validators import DataRequired, Email, Length, Optional, ValidationError, EqualTo
from flask_wtf.csrf import CSRFProtect
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from datetime import datetime
import re

# =======================
# APP CONFIGURATION
# =======================
app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-very-secure-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# 🔐 Security settings
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['REMEMBER_COOKIE_HTTPONLY'] = True
app.config['REMEMBER_COOKIE_SECURE'] = True

# =======================
# EXTENSIONS
# =======================
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'warning'

# =======================
# DATABASE MODELS
# =======================
class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(100), nullable=False)
    contacts = db.relationship('Contact', backref='owner', lazy=True)

class Contact(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    first_name = db.Column(db.String(50))
    last_name = db.Column(db.String(50))
    email = db.Column(db.String(120))
    phone = db.Column(db.String(20))
    company = db.Column(db.String(100))
    job_title = db.Column(db.String(100))
    address = db.Column(db.String(200))
    city = db.Column(db.String(50))
    state = db.Column(db.String(50))
    postal_code = db.Column(db.String(20))
    country = db.Column(db.String(50))
    website = db.Column(db.String(100))
    birthday = db.Column(db.String(20))
    notes = db.Column(db.Text)
    preferred_contact = db.Column(db.String(50))
    subscribe = db.Column(db.Boolean, default=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# =======================
# VALIDATORS
# =======================
def no_sql_injection(form, field):
    pattern = re.compile(r"(;|--|\b(SELECT|INSERT|DELETE|DROP|UPDATE|UNION|ALTER|CREATE)\b)", re.IGNORECASE)
    if field.data and pattern.search(field.data):
        raise ValidationError("Invalid characters detected.")

# =======================
# FORMS
# =======================
class RegisterForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), no_sql_injection])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    confirm = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Register')

    def validate_email(self, email):
        if User.query.filter_by(email=email.data).first():
            raise ValidationError('This email is already registered.')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), no_sql_injection])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class ContactForm(FlaskForm):
    first_name = StringField('First Name', validators=[DataRequired()])
    last_name = StringField('Last Name', validators=[Optional()])
    email = StringField('Email', validators=[Email(), Optional()])
    phone = StringField('Phone', validators=[Optional()])
    company = StringField('Company', validators=[Optional()])
    job_title = StringField('Job Title', validators=[Optional()])
    address = StringField('Address', validators=[Optional()])
    city = StringField('City', validators=[Optional()])
    state = StringField('State', validators=[Optional()])
    postal_code = StringField('Postal Code', validators=[Optional()])
    country = StringField('Country', validators=[Optional()])
    website = StringField('Website', validators=[Optional()])
    birthday = StringField('Birthday', validators=[Optional()])
    notes = TextAreaField('Notes', validators=[Optional()])
    preferred_contact = SelectField('Preferred Contact', choices=[('Email', 'Email'), ('Phone', 'Phone')])
    subscribe = BooleanField('Subscribe to Newsletter')
    submit = SubmitField('Save Contact')

# =======================
# ROUTES
# =======================
@app.route('/')
def home():
    return redirect(url_for('login'))

# --- Register ---
@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        hashed_pw = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        new_user = User(email=form.email.data, password=hashed_pw)
        db.session.add(new_user)
        db.session.commit()
        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

# --- Login ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            login_user(user)
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email or password.', 'danger')
    return render_template('login.html', form=form)

# --- Dashboard ---
@app.route('/dashboard')
@login_required
def dashboard():
    contacts = Contact.query.filter_by(user_id=current_user.id).all()
    current_time = datetime.now().strftime("%A, %d %B %Y - %I:%M %p")
    year = datetime.now().year
    return render_template(
        'dashboard.html',
        current_user=current_user,
        contacts=contacts,
        current_time=current_time,
        year=year
    )

# --- Contact Form ---
@app.route('/contact', methods=['GET', 'POST'])
@login_required
def contact():
    form = ContactForm()
    if form.validate_on_submit():
        new_contact = Contact(
            user_id=current_user.id,
            first_name=form.first_name.data,
            last_name=form.last_name.data,
            email=form.email.data,
            phone=form.phone.data,
            company=form.company.data,
            job_title=form.job_title.data,
            address=form.address.data,
            city=form.city.data,
            state=form.state.data,
            postal_code=form.postal_code.data,
            country=form.country.data,
            website=form.website.data,
            birthday=form.birthday.data,
            notes=form.notes.data,
            preferred_contact=form.preferred_contact.data,
            subscribe=form.subscribe.data
        )
        db.session.add(new_contact)
        db.session.commit()
        flash('Contact saved successfully!', 'success')
        return redirect(url_for('dashboard'))
    year = datetime.now().year
    return render_template('contact.html', form=form, year=year)

# --- Logout ---
@app.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    flash('You have been securely logged out.', 'info')
    return redirect(url_for('login'))

# --- Error Handlers ---
@app.errorhandler(404)
def not_found_error(error):
    return render_template('error.html', error_code=404, message="Page not found."), 404

@app.errorhandler(500)
def internal_error(error):
    return render_template('error.html', error_code=500, message="Internal server error."), 500

# =======================
# MAIN ENTRY POINT
# =======================
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
