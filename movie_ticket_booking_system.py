#Problem staement 2: Movie Ticket Booking System
#Initialize sample data:
#GET http://127.0.0.1:5000/init-sample

! pip install flask sqlalchemy flask_sqlalchemy werkzeug

from datetime import datetime, timedelta
import uuid
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import CheckConstraint, UniqueConstraint, func, and_
from werkzeug.security import generate_password_hash, check_password_hash
import threading

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///movie_booking.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String, unique=True, nullable=False)
    password_hash = db.Column(db.String, nullable=False)
    role = db.Column(db.String, nullable=False)  # 'admin' or 'customer'
    token = db.Column(db.String, unique=True, nullable=True)

    bookings = db.relationship('Booking', back_populates='user')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Movie(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String, nullable=False)
    description = db.Column(db.String, nullable=True)
    duration_minutes = db.Column(db.Integer, nullable=False, default=120)

    shows = db.relationship('Show', back_populates='movie', cascade='all, delete-orphan')

class Show(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    movie_id = db.Column(db.Integer, db.ForeignKey('movie.id'), nullable=False)
    start_time = db.Column(db.String, nullable=False)  # ISO datetime string
    ticket_price = db.Column(db.Integer, nullable=False)

    movie = db.relationship('Movie', back_populates='shows')
    seats = db.relationship('Seat', back_populates='show', cascade='all, delete-orphan')
    bookings = db.relationship('Booking', back_populates='show')

class Seat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    show_id = db.Column(db.Integer, db.ForeignKey('show.id'), nullable=False)
    seat_number = db.Column(db.Integer, nullable=False)
    available = db.Column(db.Boolean, default=True, nullable=False)

    show = db.relationship('Show', back_populates='seats')

    __table_args__ = (
        UniqueConstraint('show_id', 'seat_number', name='uix_show_seat'),
    )

class Booking(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    show_id = db.Column(db.Integer, db.ForeignKey('show.id'), nullable=False)
    created_at = db.Column(db.String, nullable=False)
    total_amount = db.Column(db.Integer, nullable=False)
    promo_code = db.Column(db.String, nullable=True)

    user = db.relationship('User', back_populates='bookings')
    show = db.relationship('Show', back_populates='bookings')
    items = db.relationship('BookingItem', back_populates='booking', cascade='all, delete-orphan')

class BookingItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    booking_id = db.Column(db.Integer, db.ForeignKey('booking.id'), nullable=False)
    seat_id = db.Column(db.Integer, db.ForeignKey('seat.id'), nullable=False, unique=True)
    price_paid = db.Column(db.Integer, nullable=False)

    booking = db.relationship('Booking', back_populates='items')
    seat = db.relationship('Seat')

class PromoCode(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String, unique=True, nullable=False)
    kind = db.Column(db.String, nullable=False)  # 'FREE_SEAT' or 'FLAT_250'
    expires_at = db.Column(db.String, nullable=True)  # ISO datetime
    active = db.Column(db.Boolean, default=True)

# Utility / Auth

booking_lock = threading.Lock()

def require_auth(roles=None):
    def decorator(fn):
        def wrapper(*args, **kwargs):
            auth = request.headers.get('Authorization')
            if not auth or not auth.startswith('Token '):
                return jsonify({'error': 'Missing token'}), 401
            token = auth.split(None, 1)[1]
            user = User.query.filter_by(token=token).first()
            if not user:
                return jsonify({'error': 'Invalid token'}), 401
            if roles and user.role not in roles:
                return jsonify({'error': 'Forbidden'}), 403
            request.user = user
            return fn(*args, **kwargs)
        wrapper.__name__ = fn.__name__
        return wrapper
    return decorator

# Helper: eligibility

def check_promo_eligibility(user):
    # Eligible if >5 bookings OR total_spent > 1500
    bookings_count = Booking.query.filter_by(user_id=user.id).count()
    total_spent = db.session.query(func.coalesce(func.sum(Booking.total_amount), 0)).filter_by(user_id=user.id).scalar()
    return (bookings_count > 5) or (total_spent > 1500)

# Auth endpoints

@app.route('/register', methods=['POST'])
def register():
    data = request.json or {}
    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'customer')
    if not username or not password:
        return jsonify({'error': 'username and password required'}), 400
    if role not in ('admin', 'customer'):
        return jsonify({'error': 'invalid role'}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'username exists'}), 400
    user = User(username=username, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return jsonify({'status': 'ok'})

@app.route('/login', methods=['POST'])
def login():
    data = request.json or {}
    username = data.get('username')
    password = data.get('password')
    user = User.query.filter_by(username=username).first()
    if not user or not user.check_password(password):
        return jsonify({'error': 'invalid credentials'}), 401
    # generate token
    token = uuid.uuid4().hex
    user.token = token
    db.session.commit()
    return jsonify({'token': token, 'role': user.role})

# Admin endpoints

@app.route('/admin/movies', methods=['POST'])
@require_auth(roles=['admin'])
def create_movie():
    data = request.json or {}
    title = data.get('title')
    description = data.get('description')
    duration = data.get('duration_minutes', 120)
    if not title:
        return jsonify({'error': 'title required'}), 400
    movie = Movie(title=title, description=description, duration_minutes=duration)
    db.session.add(movie)
    db.session.commit()
    return jsonify({'movie_id': movie.id}), 201

@app.route('/admin/movies/<int:movie_id>', methods=['PUT'])
@require_auth(roles=['admin'])
def update_movie(movie_id):
    movie = Movie.query.get(movie_id)
    if not movie:
        return jsonify({'error': 'not found'}), 404
    data = request.json or {}
    movie.title = data.get('title', movie.title)
    movie.description = data.get('description', movie.description)
    movie.duration_minutes = data.get('duration_minutes', movie.duration_minutes)
    db.session.commit()
    return jsonify({'status': 'ok'})

@app.route('/admin/movies/<int:movie_id>', methods=['DELETE'])
@require_auth(roles=['admin'])
def delete_movie(movie_id):
    movie = Movie.query.get(movie_id)
    if not movie:
        return jsonify({'error': 'not found'}), 404
    db.session.delete(movie)
    db.session.commit()
    return jsonify({'status': 'ok'})

@app.route('/admin/shows', methods=['POST'])
@require_auth(roles=['admin'])
def create_show():
    data = request.json or {}
    movie_id = data.get('movie_id')
    start_time = data.get('start_time')
    ticket_price = int(data.get('ticket_price', 100))
    seats_count = int(data.get('seats_count', 100))
    if not movie_id or not start_time:
        return jsonify({'error': 'movie_id and start_time required'}), 400
    movie = Movie.query.get(movie_id)
    if not movie:
        return jsonify({'error': 'movie not found'}), 404
    show = Show(movie=movie, start_time=start_time, ticket_price=ticket_price)
    db.session.add(show)
    db.session.flush()  # get show.id
    # create seats
    seats = [Seat(show_id=show.id, seat_number=i+1, available=True) for i in range(seats_count)]
    db.session.add_all(seats)
    db.session.commit()
    return jsonify({'show_id': show.id}), 201

@app.route('/admin/bookings', methods=['GET'])
@require_auth(roles=['admin'])
def admin_view_bookings():
    bookings = Booking.query.order_by(Booking.created_at.desc()).all()
    out = []
    for b in bookings:
        out.append({
            'booking_id': b.id,
            'user': b.user.username,
            'show_id': b.show_id,
            'created_at': b.created_at,
            'total_amount': b.total_amount,
            'promo_code': b.promo_code,
            'seats': [item.seat.seat_number for item in b.items]
        })
    return jsonify(out)

# Customer endpoints

@app.route('/shows', methods=['GET'])
def list_shows():
    # optional filters: movie_title
    movie_title = request.args.get('movie_title')
    q = Show.query.join(Movie)
    if movie_title:
        q = q.filter(Movie.title.ilike(f"%{movie_title}%"))
    shows = q.all()
    out = []
    for s in shows:
        available_count = Seat.query.filter_by(show_id=s.id, available=True).count()
        out.append({
            'show_id': s.id,
            'movie_title': s.movie.title,
            'start_time': s.start_time,
            'ticket_price': s.ticket_price,
            'available_seats': available_count
        })
    return jsonify(out)

@app.route('/bookings', methods=['POST'])
@require_auth(roles=['customer'])
def create_booking():
    data = request.json or {}
    show_id = data.get('show_id')
    seat_numbers = data.get('seat_numbers') or []
    promo_code = data.get('promo_code')

    if not show_id or not seat_numbers:
        return jsonify({'error': 'show_id and seat_numbers required'}), 400

    user = request.user

    # Validate show
    show = Show.query.get(show_id)
    if not show:
        return jsonify({'error': 'show not found'}), 404

    # Promo validation
    promo = None
    promo_kind = None
    if promo_code:
        promo = PromoCode.query.filter_by(code=promo_code, active=True).first()
        if not promo:
            return jsonify({'error': 'invalid promo code'}), 400
        if promo.expires_at and datetime.fromisoformat(promo.expires_at) < datetime.utcnow():
            return jsonify({'error': 'promo expired'}), 400
        # check customer eligibility
        if not check_promo_eligibility(user):
            return jsonify({'error': 'user not eligible for promo'}), 400
        promo_kind = promo.kind

    if not booking_lock.acquire(blocking=False):
        return jsonify({'error': 'Another booking in progress, try again'}), 429

    try:
        conn = db.engine.connect()
        conn.execute('BEGIN IMMEDIATE')
        session = db.session

        # Attempt to reserve each seat atomically using an UPDATE ... WHERE available=1
        seat_rows = []
        seat_price = show.ticket_price
        seats_to_book = []
        for sn in seat_numbers:
            # Find seat id
            seat = session.query(Seat).filter_by(show_id=show_id, seat_number=sn).with_for_update().first()
            if not seat:
                conn.execute('ROLLBACK')
                return jsonify({'error': f'seat {sn} not found'}), 404
            if not seat.available:
                conn.execute('ROLLBACK')
                return jsonify({'error': f'seat {sn} not available'}), 400
            seats_to_book.append(seat)

        # If all seats are available, mark them unavailable
        for seat in seats_to_book:
            # Direct update to ensure atomic change
            updated = session.query(Seat).filter_by(id=seat.id, available=True).update({"available": False})
            if updated != 1:
                conn.execute('ROLLBACK')
                return jsonify({'error': 'seat reservation failed due to concurrency'}), 409

        # Calculate total
        total_amount = seat_price * len(seats_to_book)
        discount = 0
        free_seat_applied = False
        if promo_kind == 'FREE_SEAT':
            # Make one seat free -> reduce total by seat_price for one seat
            discount = seat_price
            free_seat_applied = True
        elif promo_kind == 'FLAT_250':
            discount = 250
        total_amount_after = max(0, total_amount - discount)

        # Create booking
        booking = Booking(user_id=user.id, show_id=show_id, created_at=datetime.utcnow().isoformat(), total_amount=total_amount_after, promo_code=promo_code)
        session.add(booking)
        session.flush()

        # Create booking items: if FREE_SEAT, set one item's price_paid=0
        applied_free = False
        for seat in seats_to_book:
            price_paid = seat_price
            if promo_kind == 'FREE_SEAT' and not applied_free:
                price_paid = 0
                applied_free = True
            elif promo_kind == 'FLAT_250' and not applied_free:
                # apply flat discount across seats proportionally (simple approach: subtract from first seat)
                price_paid = max(0, price_paid - 250)
                applied_free = True

            bi = BookingItem(booking_id=booking.id, seat_id=seat.id, price_paid=price_paid)
            session.add(bi)

        session.commit()
        conn.close()

        return jsonify({'booking_id': booking.id, 'total_amount': booking.total_amount, 'seats': [s.seat_number for s in seats_to_book]})

    except Exception as e:
        try:
            db.session.rollback()
        except:
            pass
        return jsonify({'error': str(e)}), 500
    finally:
        try:
            booking_lock.release()
        except:
            pass

@app.route('/bookings', methods=['GET'])
@require_auth(roles=['customer'])
def view_own_bookings():
    user = request.user
    bookings = Booking.query.filter_by(user_id=user.id).order_by(Booking.created_at.desc()).all()
    out = []
    for b in bookings:
        out.append({
            'booking_id': b.id,
            'show_id': b.show_id,
            'created_at': b.created_at,
            'total_amount': b.total_amount,
            'promo_code': b.promo_code,
            'seats': [item.seat.seat_number for item in b.items]
        })
    return jsonify(out)

# Admin helper: create sample data

@app.route('/init-sample', methods=['GET'])
def init_sample():
    db.drop_all()
    db.create_all()

    # create users
    admin = User(username='admin', role='admin')
    admin.set_password('adminpass')
    customer = User(username='alice', role='customer')
    customer.set_password('alicepass')
    db.session.add_all([admin, customer])

    # promos
    p1 = PromoCode(code='FREE_SEAT', kind='FREE_SEAT', expires_at=(datetime.utcnow() + timedelta(days=30)).isoformat(), active=True)
    p2 = PromoCode(code='FLAT_250', kind='FLAT_250', expires_at=(datetime.utcnow() + timedelta(days=30)).isoformat(), active=True)
    db.session.add_all([p1, p2])

    # movie + show
    m = Movie(title='The Great Adventure', description='Action movie', duration_minutes=130)
    db.session.add(m)
    db.session.flush()
    show = Show(movie_id=m.id, start_time=(datetime.utcnow() + timedelta(days=1)).isoformat(), ticket_price=200)
    db.session.add(show)
    db.session.flush()

    # seats
    seats = [Seat(show_id=show.id, seat_number=i+1, available=True) for i in range(50)]
    db.session.add_all(seats)
    db.session.commit()

    return jsonify({'status': 'sample created'})

# Run

if __name__ == '__main__':
    db.create_all()
    print('Running Movie Ticket Booking System on http://127.0.0.1:5000')
    app.run(debug=True)
