import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
// 글꼴: 한글까지 칸이 맞는 고정폭 나눔고딕코딩 (한글·라틴, 400·700)
import '@fontsource/nanum-gothic-coding/korean-400.css'
import '@fontsource/nanum-gothic-coding/korean-700.css'
import '@fontsource/nanum-gothic-coding/latin-400.css'
import '@fontsource/nanum-gothic-coding/latin-700.css'
import './styles.css'
import App from './App.jsx'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
