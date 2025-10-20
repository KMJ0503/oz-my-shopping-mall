const jwt = require("jsonwebtoken");

exports.protect = (req, res, next) => {
  let token;

  if (
    req.headers.authorization &&
    req.headers.authorization.startsWith("Bearer")
  ) {
    try {
      // 1. Authorization 헤더에서 토큰 추출
      // Get token from header (e.g., "Bearer eyJhbGciOiJI...")
      token = req.headers.authorization.split(" ")[1];

      // 2. 토큰 검증
      // Verify token
      const decoded = jwt.verify(token, process.env.JWT_SECRET);

      // 3. 사용자 정보를 req.user에 저장
      // Attach user to the request object
      req.user = decoded;

      // 4. next() 호출
      next();
    } catch (error) {
      res.status(401).json({ message: "Not authorized, token failed" });
    }
  }

  if (!token) {
    res.status(401).json({ message: "Not authorized, no token" });
  }
};
