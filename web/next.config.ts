import type { NextConfig } from "next";

// Trình duyệt chỉ gọi cùng origin (/api/...); Next chuyển tiếp sang FastAPI nên không cần mở CORS.
const API_URL = process.env.API_URL || "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  distDir: process.env.NEXT_DIST_DIR || ".next",
  async rewrites() {
    return [
      { source: "/api/:path*", destination: `${API_URL}/api/:path*` },
      { source: "/health", destination: `${API_URL}/health` },
    ];
  },
};
export default nextConfig;
