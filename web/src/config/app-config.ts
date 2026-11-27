import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "KESTREL",
  version: packageJson.version,
  copyright: `© ${currentYear}, KESTREL.`,
  meta: {
    title: "KESTREL — Autonomous Penetration Testing Console",
    description: "Console for the LLM-driven autonomous penetration testing system",
  },
};
