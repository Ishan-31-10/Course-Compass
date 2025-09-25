require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

const PORT = process.env.PORT || 5001;
const MONGO =
  process.env.MONGO_URI || "mongodb://localhost:27017/mern_assessment";
const JWT_SECRET = process.env.JWT_SECRET || "secret";

mongoose
  .connect(MONGO)
  .then(() => console.log("Auth DB connected"))
  .catch((err) => console.error(err));

const adminSchema = new mongoose.Schema({
  email: { type: String, unique: true },
  password: String,
  name: String,
});
const Admin = mongoose.model("Admin", adminSchema);

// signup (admin)
app.post("/api/auth/signup", async (req, res) => {
  try {
    const { email, password, name } = req.body;
    const hashed = await bcrypt.hash(password, 10);
    const admin = new Admin({ email, password: hashed, name });
    await admin.save();
    res.json({ ok: true, adminId: admin._id });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// login
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const admin = await Admin.findOne({ email });
    if (!admin) return res.status(401).json({ error: "Invalid credentials" });
    const match = await bcrypt.compare(password, admin.password);
    if (!match) return res.status(401).json({ error: "Invalid credentials" });
    const token = jwt.sign({ id: admin._id, email: admin.email }, JWT_SECRET, {
      expiresIn: "8h",
    });
    res.json({ token });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: "No token" });
  const token = header.replace("Bearer ", "");
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: "Invalid token" });
  }
}

app.get("/api/admin-only", authMiddleware, (req, res) => {
  res.json({ secret: "Only for admins", user: req.user });
});

app.listen(PORT, () => console.log("Auth service running on", PORT));
