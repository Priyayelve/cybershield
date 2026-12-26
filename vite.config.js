export default {
  server: { proxy: { "/api": "http://127.0.0.1:5050" } },
  build: {
    rollupOptions: {
      output: {
        manualChunks: { charts: ["recharts"] },
      },
    },
  },
};
