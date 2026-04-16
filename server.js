// backend/server.js
const express = require('express');
const mysql = require('mysql2/promise');
const { S3Client, PutObjectCommand } = require('@aws-sdk/client-s3');
const { Upload } = require('@aws-sdk/lib-storage');
const multer = require('multer');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
require('dotenv').config();

const app = express();

app.use(
  cors({
    origin: process.env.CORS_ORIGIN || '*',
  }),
);
app.use(express.json({ limit: '1mb' }));

const PORT = Number(process.env.PORT || 5000);

// RDS/MySQL Connection
const db = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
});

function getAccessCodeFromRequest(req) {
  const headerCode = req.header('x-access-code');
  if (headerCode) return String(headerCode).trim();

  const auth = req.header('authorization');
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice('bearer '.length).trim();
  }

  return null;
}

async function requireAuth(req, res, next) {
  try {
    const code = getAccessCodeFromRequest(req);
    if (!code) return res.status(401).json({ message: 'Access code wajib diisi.' });

    // Query semua user dari database (termasuk petugas)
    const [rows] = await db.execute('SELECT id, name, access_code, role FROM users WHERE access_code = ? LIMIT 1', [code]);
    if (!rows.length) return res.status(401).json({ message: 'Kode akses tidak ditemukan.' });

    req.user = rows[0];
    return next();
  } catch (err) {
    return next(err);
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user) return res.status(500).json({ message: 'Auth middleware belum dijalankan.' });
    if (req.user.role !== role) return res.status(403).json({ message: 'Akses ditolak.' });
    return next();
  };
}

function toNumber(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function safeImageExt(mimetype) {
  if (mimetype === 'image/jpeg') return '.jpg';
  if (mimetype === 'image/png') return '.png';
  if (mimetype === 'image/webp') return '.webp';
  return null;
}

const uploadLimits = { fileSize: 5 * 1024 * 1024 }; // 5MB

function imageFileFilter(req, file, cb) {
  const ext = safeImageExt(file.mimetype);
  if (!ext) return cb(new Error('Hanya file gambar (JPG/PNG/WEBP) yang diizinkan.'), false);
  return cb(null, true);
}

const hasS3Config = Boolean(
  process.env.AWS_ACCESS_KEY &&
    process.env.AWS_SECRET_KEY &&
    process.env.AWS_REGION &&
    process.env.S3_BUCKET,
);

let s3Client = null;

if (hasS3Config) {
  s3Client = new S3Client({
    region: process.env.AWS_REGION,
    credentials: {
      accessKeyId: process.env.AWS_ACCESS_KEY,
      secretAccessKey: process.env.AWS_SECRET_KEY,
    },
  });
}

let upload;

if (hasS3Config) {
  // Multer memory storage for S3 upload
  upload = multer({
    limits: uploadLimits,
    fileFilter: imageFileFilter,
    storage: multer.memoryStorage(),
  });
} else {
  const uploadsDir = path.join(__dirname, 'uploads');
  if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });
  app.use('/uploads', express.static(uploadsDir));

  upload = multer({
    limits: uploadLimits,
    fileFilter: imageFileFilter,
    storage: multer.diskStorage({
      destination: (req, file, cb) => cb(null, uploadsDir),
      filename: (req, file, cb) => {
        const ext = safeImageExt(file.mimetype);
        const id = crypto.randomBytes(16).toString('hex');
        cb(null, `${Date.now()}-${id}${ext}`);
      },
    }),
  });
}

// Upload to S3 helper
async function uploadToS3(file) {
  const ext = safeImageExt(file.mimetype);
  const filename = `reports/${Date.now()}-${crypto.randomBytes(16).toString('hex')}${ext}`;

  const upload_obj = new Upload({
    client: s3Client,
    params: {
      Bucket: process.env.S3_BUCKET,
      Key: filename,
      Body: file.buffer,
      ContentType: file.mimetype,
    },
  });

  await upload_obj.done();
  return `https://${process.env.S3_BUCKET}.s3.${process.env.AWS_REGION}.amazonaws.com/${filename}`;
}

app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

// AUTH
app.post('/api/auth/signup', async (req, res, next) => {
  try {
    const name = String(req.body?.name || '').trim();
    if (!name) return res.status(400).json({ message: 'Nama wajib diisi.' });
    if (name.length > 120) return res.status(400).json({ message: 'Nama terlalu panjang.' });

    // generate 6-digit access code, retry for uniqueness
    let accessCode = null;
    for (let i = 0; i < 8; i++) {
      const candidate = String(Math.floor(100000 + Math.random() * 900000));
      const [exists] = await db.execute('SELECT id FROM users WHERE access_code = ? LIMIT 1', [candidate]);
      if (!exists.length) {
        accessCode = candidate;
        break;
      }
    }

    if (!accessCode) return res.status(500).json({ message: 'Gagal membuat kode unik. Coba lagi.' });

    const [result] = await db.execute(
      'INSERT INTO users (name, access_code, role) VALUES (?, ?, ?) ',
      [name, accessCode, 'masyarakat'],
    );

    res.status(201).json({ id: result.insertId, name, access_code: accessCode, role: 'masyarakat' });
  } catch (err) {
    return next(err);
  }
});

async function handleLogin(req, res, next) {
  try {
    const code = String(req.body?.code || '').trim();
    if (!code) return res.status(400).json({ message: 'Kode wajib diisi.' });

    // Query dari database untuk semua user (termasuk petugas)
    const [rows] = await db.execute('SELECT id, name, access_code, role FROM users WHERE access_code = ? LIMIT 1', [code]);
    if (!rows.length) return res.status(401).json({ message: 'Kode akses salah.' });

    return res.json(rows[0]);
  } catch (err) {
    return next(err);
  }
}


app.post('/api/auth/login', handleLogin);
// Backward-compatible endpoint
app.post('/api/login', handleLogin);

// REPORTS
app.get('/api/reports', requireAuth, async (req, res, next) => {
  try {
    const mine = String(req.query?.mine || '').toLowerCase() === 'true';

    if (req.user.role === 'masyarakat') {
      const [rows] = await db.execute(
        `SELECT r.id, r.user_id, r.photo_url, r.lat, r.lng, r.description, r.status, r.created_at,
                s.pickup_date, s.pickup_time
           FROM reports r
           LEFT JOIN schedules s ON s.report_id = r.id
          WHERE r.user_id = ?
          ORDER BY r.created_at DESC`,
        [req.user.id],
      );
      return res.json(rows);
    }

    // petugas: allow all (or mine=false)
    if (mine) {
      // petugas doesn't have user_id; return all anyway
    }

    const [rows] = await db.execute(
      `SELECT r.id, r.user_id, u.name AS reporter_name, r.photo_url, r.lat, r.lng, r.description, r.status, r.created_at,
              s.pickup_date, s.pickup_time
         FROM reports r
         JOIN users u ON u.id = r.user_id
         LEFT JOIN schedules s ON s.report_id = r.id
        ORDER BY r.created_at DESC`,
    );
    return res.json(rows);
  } catch (err) {
    return next(err);
  }
});

app.post('/api/reports', requireAuth, requireRole('masyarakat'), upload.single('photo'), async (req, res, next) => {
  try {
    const lat = toNumber(req.body?.lat);
    const lng = toNumber(req.body?.lng);
    const description = String(req.body?.description || '').trim();

    if (lat === null || lng === null) return res.status(400).json({ message: 'Koordinat tidak valid.' });
    if (!req.file) return res.status(400).json({ message: 'Foto wajib diunggah.' });
    if (description.length > 1000) return res.status(400).json({ message: 'Deskripsi terlalu panjang.' });

    let photoUrl;
    if (hasS3Config) {
      photoUrl = await uploadToS3(req.file);
    } else {
      photoUrl = `${req.protocol}://${req.get('host')}/uploads/${req.file.filename}`;
    }

    const [result] = await db.execute(
      'INSERT INTO reports (user_id, photo_url, lat, lng, description, status) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.id, photoUrl, lat, lng, description, 'Pending'],
    );

    res.status(201).json({ id: result.insertId, message: 'Laporan terkirim!' });
  } catch (err) {
    return next(err);
  }
});

app.post('/api/reports/:id/schedule', requireAuth, requireRole('petugas'), async (req, res, next) => {
  try {
    const reportId = Number(req.params.id);
    const pickup_date = String(req.body?.pickup_date || '').trim();
    const pickup_time = String(req.body?.pickup_time || '').trim();

    if (!Number.isFinite(reportId)) return res.status(400).json({ message: 'ID laporan tidak valid.' });
    if (!pickup_date || !pickup_time) return res.status(400).json({ message: 'Tanggal & jam pickup wajib diisi.' });

    await db.execute(
      `INSERT INTO schedules (report_id, pickup_date, pickup_time)
       VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE pickup_date = VALUES(pickup_date), pickup_time = VALUES(pickup_time), updated_at = CURRENT_TIMESTAMP`,
      [reportId, pickup_date, pickup_time],
    );

    // set status to Dijadwalkan unless already Selesai
    await db.execute(
      `UPDATE reports
          SET status = CASE WHEN status = 'Selesai' THEN status ELSE 'Dijadwalkan' END,
              updated_at = CURRENT_TIMESTAMP
        WHERE id = ?`,
      [reportId],
    );

    res.json({ message: 'Jadwal pickup disimpan.' });
  } catch (err) {
    return next(err);
  }
});

app.patch('/api/reports/:id/status', requireAuth, requireRole('petugas'), async (req, res, next) => {
  try {
    const reportId = Number(req.params.id);
    const status = String(req.body?.status || '').trim();

    const allowed = new Set(['Pending', 'Dijadwalkan', 'Selesai']);
    if (!Number.isFinite(reportId)) return res.status(400).json({ message: 'ID laporan tidak valid.' });
    if (!allowed.has(status)) return res.status(400).json({ message: 'Status tidak valid.' });

    await db.execute('UPDATE reports SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [status, reportId]);
    
    // Jika status Selesai, hapus jadwal pickup-nya otomatis
    if (status === 'Selesai') {
      console.log(`Deleting schedule for report ${reportId} because status is Selesai`);
      try {
        const [result] = await db.execute('DELETE FROM schedules WHERE report_id = ?', [reportId]);
        console.log(`Deleted ${result.affectedRows} schedule(s) for report ${reportId}`);
      } catch (deleteErr) {
        console.error('Error deleting schedule:', deleteErr);
      }
    }
    
    res.json({ message: 'Status diperbarui.' });
  } catch (err) {
    return next(err);
  }
});

// Error handler
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err);
  const message = err?.message || 'Terjadi kesalahan.';
  res.status(500).json({ message });
});

app.listen(PORT, () => {
  console.log(`Backend running on port ${PORT}`);
});
