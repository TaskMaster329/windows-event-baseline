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
          950: "#0f1419",
          900: "#151b23",
          800: "#1c2430",
          700: "#2a3444",
        },
        paper: {
          50: "#f5f3ef",
          100: "#ebe7df",
          200: "#d9d2c5",
        },
        accent: {
          DEFAULT: "#1f6feb",
          soft: "#dbeafe",
        },
      },
    },
  },
  plugins: [],
};
