const express = require("express");
const axios = require("axios");
const cors = require("cors");
require("dotenv").config();

const app = express();
app.use(cors());
app.use(express.json());

// Add GitHub token header
const headers = process.env.GITHUB_TOKEN
  ? { Authorization: `token ${process.env.GITHUB_TOKEN}` }
  : {};

// REGEX patterns to detect API keys / secrets
const SECRET_PATTERNS = [
  /api[_-]?key\s*=\s*['"][A-Za-z0-9_\-]{16,}['"]/i,
  /secret\s*=\s*['"][A-Za-z0-9_\-]{16,}['"]/i,
  /token\s*=\s*['"][A-Za-z0-9_\-]{16,}['"]/i,
  /gh[pousr]_[A-Za-z0-9]{20,}/,             // GitHub Token
];

app.get("/api/scan/:user", async (req, res) => {
  const { user } = req.params;

  try {
    // Get user repos
    const ghRes = await axios.get(
      `https://api.github.com/users/${user}/repos`,
      { headers }
    );

    const repos = ghRes.data;

    const results = await Promise.all(
      repos.map(async (repo) => {
        const issues = [];

        const sensitiveFiles = [
          ".env",
          "id_rsa",
          "config.json",
          "secrets.yml",
          ".pem",
        ];

        let repoFiles = [];

        // Get repo contents
        try {
          const res = await axios.get(
            `https://api.github.com/repos/${user}/${repo.name}/contents`,
            { headers }
          );
          repoFiles = res.data;
        } catch (err) {
          if (err.response?.status === 404) {
            repoFiles = [];
          } else {
            throw err;
          }
        }

        const fileNames = repoFiles.map((f) => f.name);

        // Check High severity files
        sensitiveFiles.forEach((file) => {
          if (fileNames.includes(file)) {
            issues.push({
              issue: `Sensitive File Detected: ${file}`,
              severity: "High",
            });
          }
        });

        // Medium Severity: Search for exposed secrets
        for (let file of repoFiles) {
          if (file.type === "file") {
            try {
              const fileRaw = await axios.get(file.download_url);
              const content = fileRaw.data;

              SECRET_PATTERNS.forEach((pattern) => {
                if (pattern.test(content)) {
                  issues.push({
                    issue: `Possible Exposed Secret in ${file.name}`,
                    severity: "Medium",
                  });
                }
              });
            } catch (e) {
              console.log(`Skipping file scan: ${file.name}`);
            }
          }
        }

        // Low severity checks
        if (!fileNames.includes("README.md")) {
          issues.push({
            issue: "Missing README.md",
            severity: "Low",
          });
        }

        if (!fileNames.includes("LICENSE")) {
          issues.push({
            issue: "Missing LICENSE",
            severity: "Low",
          });
        }

        return {
          repoName: repo.name,
          issues,
        };
      })
    );

    res.json({ success: true, data: results });
  } catch (err) {
    console.log("SCAN ERROR:", err.response?.data || err.message);
    res.status(500).json({
      success: false,
      message: "Failed to scan GitHub user/org",
    });
  }
});

app.listen(5000, () =>
  console.log("Server running at http://localhost:5000")
);
