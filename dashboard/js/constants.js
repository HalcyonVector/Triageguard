/** Fixed labels and orderings used across the views. */

export const SEV = ["critical", "high", "medium", "low", "info"];

export const TACTICS = [
  "Execution",
  "Defense Evasion",
  "Credential Access",
  "Command and Control",
  "Impact",
];

export const TABS = {
  board: ["Board", "all", "Every analysed dump side by side"],
  redteam: [
    "Red team",
    "all",
    "Prompt-injection attacks against the LLM report, before and after the defences",
  ],
  validation: [
    "Validation",
    "all",
    "How we know the detectors are right, and every key recovered from memory",
  ],
  methods: ["Methods", "all", "How every score is computed, and the standard each rule rests on"],
  summary: ["Summary", "dump", "How the risk score was built and what to act on"],
  crypto: ["Cryptography", "dump", "Ciphers, RSA keys and credentials found in memory"],
  attack: ["ATT&CK", "dump", "Findings mapped to MITRE ATT&CK techniques"],
  findings: ["Findings", "dump", "Every finding, filterable"],
  report: ["Report", "dump", "The generated report, with clickable citations"],
};
