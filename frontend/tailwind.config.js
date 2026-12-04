/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      fontFamily: {
        sans: ['"IBM Plex Sans"', "Segoe UI", "sans-serif"],
        mono: ['"IBM Plex Mono"', "Consolas", "monospace"],
      },
      colors: {
        ink: {
          950: "#0c0f14",
          900: "#12171f",
          800: "#1a222d",
          700: "#263040",
          600: "#3d4d63",
        },
        paper: {
          50: "#f4f6f8",
          100: "#e8ecf0",
          200: "#cdd5de",
          300: "#b0bcc9",
        },
        accent: {
          DEFAULT: "#2563eb",
          soft: "#dbeafe",
          muted: "#1e40af",
        },
        soc: {
          border: "#2a3444",
          sidebar: "#12171f",
          header: "#f4f6f8",
        },
      },
    },
  },
  plugins: [],
};