const pool = require("../config/db");
// 정답지에서는 bcrypt 사용
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

// 회원가입
exports.signup = async (email, password, name) => {
  const connection = await pool.getConnection();
  try {
    // 1. 이메일 중복 확인
    // Check if user already exists
    const [rows] = await connection.query(
      "SELECT * FROM users WHERE email = ?",
      [email]
    );
    if (rows.length > 0) {
      throw new Error("User with this email already exists");
    }

    // 2. 비밀번호 해시화 (saltRounds: 10)
    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // 3. 사용자 데이터베이스에 저장
    // Insert new user
    const [result] = await connection.query(
      "INSERT INTO users (email, password, name) VALUES (?, ?, ?)",
      [email, hashedPassword, name]
    );

    // 4. 사용자 ID 반환
    return result.insertId;
  } finally {
    connection.release();
  }
};

// 로그인
exports.login = async (email, password) => {
  const connection = await pool.getConnection();
  try {
    // 1. 이메일로 사용자 조회
    // Find user by email
    const [rows] = await connection.query(
      "SELECT * FROM users WHERE email = ?",
      [email]
    );
    if (rows.length === 0) {
      throw new Error("Invalid email or password");
    }

    const user = rows[0];

    // 2. 비밀번호 검증
    // Compare passwords
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      throw new Error("Invalid email or password");
    }

    // 3. JWT 토큰 생성 및 반환
    // Generate JWT
    const payload = {
      userId: user.id,
      email: user.email,
      name: user.name,
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: "1h", // Token expires in 1 hour
    });

    return token;
  } finally {
    connection.release();
    // 연결 해제 필수!
  }
};
