import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  experimental: {
    // serverComponentsExternalPackages moved to serverExternalPackages in Next 15
  },
  serverExternalPackages: ["@prisma/client", "bcryptjs"],
  images: {
    remotePatterns: [
      {
        // Images produits ASWO (thumbnails via thumb.php)
        protocol: "https",
        hostname: "shop.euras.com",
      },
    ],
  },
};

export default nextConfig;
