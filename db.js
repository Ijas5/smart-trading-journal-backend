const { Pool } = require("pg");

const connectionString = process.env.DATABASE_URL;
const host = process.env.DB_HOST || "localhost";
const isLocal = connectionString
  ? connectionString.includes("localhost") || connectionString.includes("127.0.0.1")
  : host === "localhost" || host === "127.0.0.1";

const pool = new Pool(
  connectionString
    ? {
        connectionString,
        ssl: isLocal ? false : { rejectUnauthorized: false },
      }
    : {
        host,
        port: Number(process.env.DB_PORT) || 5432,
        user: process.env.DB_USER,
        password: process.env.DB_PASSWORD,
        database: process.env.DB_NAME,
        ssl: isLocal ? false : { rejectUnauthorized: false },
      }
);

pool.on("connect", () => {
  console.log("✅ PostgreSQL connected");
});

pool.on("error", (err) => {
  console.error("❌ PostgreSQL error:", err.message);
});

module.exports = pool;