import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "CHIMERA",
  version: packageJson.version,
  copyright: `© ${currentYear}, CHIMERA.`,
  meta: {
    title: "CHIMERA — Autonomous Penetration Testing Console",
    description: "Console for the LLM-driven autonomous penetration testing system",
  },
};
