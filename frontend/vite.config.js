import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// 개발: npm run dev → http://localhost:5173 (API는 파이썬 대시보드 8000으로 넘김)
// 배포: npm run build → dist/ 를 파이썬 대시보드가 그대로 내준다
const API = process.env.LINKUD_API || 'http://127.0.0.1:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      // 승인(POST)은 같은 출처만 받으므로 Origin을 API 주소로 맞춰서 넘긴다
      '/api': { target: API, headers: { Origin: API } },
      '/dev.csv': { target: API },
    },
  },
  build: { outDir: 'dist', assetsDir: 'assets', sourcemap: false },
})
