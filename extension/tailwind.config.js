/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: [
    "./index.html",
    "./dashboard.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: '#070b14',
          slate: '#0d1527',
          card: '#111c35',
          border: 'rgba(148, 163, 184, 0.12)',
          accent: '#06b6d4',
        }
      }
    },
  },
  plugins: [],
}
