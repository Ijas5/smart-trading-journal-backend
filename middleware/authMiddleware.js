
const jwt = require("jsonwebtoken");

const authMiddleware = (req, res, next) => {
  // 1. Get Authorization header
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({
      success: false,
      error: "Access denied. Authentication token required."
    });
  }

  // 2. Extract token
  const token = authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({
      success: false,
      error: "Invalid authentication token."
    });
  }

  // 3. Check JWT secret configuration
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    console.error("JWT_SECRET is not configured.");

    return res.status(500).json({
      success: false,
      error: "Authentication service configuration error."
    });
  }

  try {
    // 4. Verify JWT token
    const decoded = jwt.verify(token, secret, {
      algorithms: ["HS256"]
    });

    // 5. Extract authenticated user ID
    if (!decoded.sub) {
      return res.status(401).json({
        success: false,
        error: "Invalid token payload."
      });
    }

    // 6. Attach authenticated user to request
    req.user = {
      id: decoded.sub
    };

    // 7. Continue to the protected route
    next();

  } catch (error) {
    if (error.name === "TokenExpiredError") {
      return res.status(401).json({
        success: false,
        error: "Session expired. Please log in again."
      });
    }

    return res.status(401).json({
      success: false,
      error: "Invalid authentication token."
    });
  }
};

module.exports = authMiddleware;
