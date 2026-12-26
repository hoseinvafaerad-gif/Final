PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, phone TEXT UNIQUE NOT NULL, role TEXT NOT NULL CHECK(role IN ('worker','employer','admin')), created_at TEXT DEFAULT CURRENT_TIMESTAMP, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS workers(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,name TEXT NOT NULL,phone TEXT NOT NULL,nationality TEXT,skill TEXT NOT NULL,province TEXT NOT NULL,city TEXT NOT NULL,area TEXT,radius REAL DEFAULT 10,origin_text TEXT,wage INTEGER,experience TEXT,bio TEXT,lat REAL,lng REAL,verified INTEGER DEFAULT 0,identity_file TEXT,skill_file TEXT,resume_file TEXT,portfolio_file TEXT,photo_file TEXT,previous_employer_phone TEXT,capacity_amount REAL,capacity_unit TEXT,wage_type TEXT,verification_status TEXT DEFAULT 'pending',created_at TEXT DEFAULT CURRENT_TIMESTAMP,updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL REFERENCES users(id),title TEXT NOT NULL,skill TEXT NOT NULL,province TEXT NOT NULL,city TEXT NOT NULL,address TEXT NOT NULL,budget INTEGER NOT NULL,time TEXT,employer TEXT NOT NULL,phone TEXT NOT NULL,description TEXT,lat REAL,lng REAL,work_amount REAL,work_unit TEXT,pricing_type TEXT,nationality_filter TEXT DEFAULT 'all',area_radius_km REAL DEFAULT 0,status TEXT DEFAULT 'open' CHECK(status IN ('open','assigned','completed','cancelled','disputed')),selected_bid_id INTEGER,created_at TEXT DEFAULT CURRENT_TIMESTAMP,updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS bids(id INTEGER PRIMARY KEY AUTOINCREMENT,job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,worker_user_id INTEGER NOT NULL REFERENCES users(id),amount INTEGER NOT NULL CHECK(amount>=0),message TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,UNIQUE(job_id,worker_user_id));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT,job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,sender_user_id INTEGER NOT NULL REFERENCES users(id),body TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS complaints(id INTEGER PRIMARY KEY AUTOINCREMENT,job_id INTEGER NOT NULL REFERENCES jobs(id),reporter_user_id INTEGER NOT NULL REFERENCES users(id),reason TEXT NOT NULL,status TEXT DEFAULT 'open',created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS ratings(id INTEGER PRIMARY KEY AUTOINCREMENT,job_id INTEGER NOT NULL REFERENCES jobs(id),from_user_id INTEGER NOT NULL REFERENCES users(id),to_user_id INTEGER NOT NULL REFERENCES users(id),score INTEGER NOT NULL CHECK(score BETWEEN 1 AND 5),comment TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,UNIQUE(job_id,from_user_id));
CREATE INDEX IF NOT EXISTS idx_jobs_status_city ON jobs(status,city);
CREATE INDEX IF NOT EXISTS idx_workers_city_skill ON workers(city,skill);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_messages_job ON messages(job_id,id);


CREATE TABLE IF NOT EXISTS otp_challenges(
 id INTEGER PRIMARY KEY AUTOINCREMENT, phone TEXT NOT NULL, role TEXT NOT NULL,
 code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
 last_sent_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_otp_phone_created ON otp_challenges(phone,created_at);
CREATE TABLE IF NOT EXISTS payments(
 id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL REFERENCES jobs(id),
 payer_user_id INTEGER NOT NULL REFERENCES users(id), payee_user_id INTEGER NOT NULL REFERENCES users(id),
 amount INTEGER NOT NULL CHECK(amount>0), currency TEXT NOT NULL DEFAULT 'IRT',
 provider TEXT NOT NULL DEFAULT 'zarinpal', authority TEXT UNIQUE, ref_id TEXT,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','failed','settled')),
 created_at TEXT DEFAULT CURRENT_TIMESTAMP, paid_at TEXT, settled_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_payments_job ON payments(job_id);
CREATE TABLE IF NOT EXISTS settlements(
 id INTEGER PRIMARY KEY AUTOINCREMENT, payment_id INTEGER NOT NULL UNIQUE REFERENCES payments(id),
 admin_user_id INTEGER NOT NULL REFERENCES users(id), amount INTEGER NOT NULL CHECK(amount>0),
 payout_reference TEXT NOT NULL, note TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS admin_audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT, admin_user_id INTEGER NOT NULL REFERENCES users(id),
 action TEXT NOT NULL, target_type TEXT, target_id INTEGER, details TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_payments_one_live_job ON payments(job_id) WHERE status IN ('pending','paid','settled');


-- Supplier marketplace: seller identity and product authenticity are separate verification tracks.
CREATE TABLE IF NOT EXISTS suppliers(
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
 business_name TEXT NOT NULL, business_type TEXT NOT NULL DEFAULT 'store', national_id TEXT, registration_no TEXT, license_no TEXT,
 province TEXT NOT NULL, city TEXT NOT NULL, address TEXT NOT NULL, phone TEXT NOT NULL, website TEXT,
 identity_status TEXT NOT NULL DEFAULT 'pending' CHECK(identity_status IN ('pending','verified','rejected','suspended')),
 business_status TEXT NOT NULL DEFAULT 'pending' CHECK(business_status IN ('pending','verified','rejected','suspended')),
 authenticity_status TEXT NOT NULL DEFAULT 'pending' CHECK(authenticity_status IN ('pending','verified','rejected')),
 rating REAL NOT NULL DEFAULT 0, rating_count INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS supplier_products(
 id INTEGER PRIMARY KEY AUTOINCREMENT, supplier_id INTEGER NOT NULL REFERENCES suppliers(id) ON DELETE CASCADE,
 category TEXT NOT NULL, title TEXT NOT NULL, brand TEXT, manufacturer TEXT, model TEXT, sku TEXT,
 specification TEXT NOT NULL DEFAULT '', unit TEXT NOT NULL, price INTEGER NOT NULL CHECK(price>=0), stock_status TEXT NOT NULL DEFAULT 'available' CHECK(stock_status IN ('available','limited','out_of_stock','quote_only')),
 min_order REAL NOT NULL DEFAULT 1, province TEXT NOT NULL, city TEXT NOT NULL, delivery_days INTEGER, shipping_note TEXT,
 product_origin TEXT, standard_code TEXT, batch_no TEXT, invoice_available INTEGER NOT NULL DEFAULT 0,
 product_auth_status TEXT NOT NULL DEFAULT 'unverified' CHECK(product_auth_status IN ('unverified','documents_pending','verified','rejected')),
 price_updated_at TEXT DEFAULT CURRENT_TIMESTAMP, active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_supplier_products_search ON supplier_products(category,title,brand,city,active);
CREATE INDEX IF NOT EXISTS idx_supplier_products_supplier ON supplier_products(supplier_id,active);
CREATE TABLE IF NOT EXISTS supplier_reviews(
 id INTEGER PRIMARY KEY AUTOINCREMENT, supplier_id INTEGER NOT NULL REFERENCES suppliers(id), reviewer_user_id INTEGER NOT NULL REFERENCES users(id),
 order_reference TEXT NOT NULL, score INTEGER NOT NULL CHECK(score BETWEEN 1 AND 5), comment TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(reviewer_user_id,order_reference)
);

CREATE TABLE IF NOT EXISTS supplier_documents( id INTEGER PRIMARY KEY AUTOINCREMENT, supplier_id INTEGER NOT NULL REFERENCES suppliers(id) ON DELETE CASCADE, document_type TEXT NOT NULL, file_name TEXT NOT NULL, original_name TEXT, mime_type TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP );
