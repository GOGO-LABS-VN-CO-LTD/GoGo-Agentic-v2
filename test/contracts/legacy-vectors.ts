// Generated offline with the V1 runtime validator and review-only manifest resolver.
export const legacyRuntime = {
  "default_agent": "codex",
  "repos": {
    "be": {
      "path": "/srv/scrubbed/be",
      "github": "example-org/example-be",
      "role": "backend-engineer",
      "checks": [
        [
          "node",
          "--version"
        ]
      ],
      "allowed_paths": [
        "src/"
      ],
      "risk": "low",
      "base": "develop"
    }
  },
  "goal_engine": {
    "topics": {
      "archive": {
        "enabled": true
      }
    },
    "owner_github_logins": {
      "12345678": "fixture-owner"
    }
  },
  "model_policy": {
    "planner": {
      "provider": "openrouter",
      "model": "anthropic/claude-fixture",
      "timeout_ms": 10000
    },
    "risk": {
      "provider": "openrouter",
      "model": "typesafe/jev-1.14"
    },
    "implement": {
      "provider": "codex",
      "model": null
    },
    "review": {
      "provider": "claude",
      "model": null
    },
    "fix": {
      "provider": "inherit-implement",
      "model": null
    },
    "provider_models": {
      "claude": {
        "implement": null,
        "review": null,
        "fix": null
      },
      "codex": {
        "implement": null,
        "review": null,
        "fix": null
      }
    }
  },
  "merge_identity": "owner-gh",
  "aws_relogin": {
    "enabled": true,
    "resend_minutes": 15
  },
  "allowed_agents": [
    "codex"
  ],
  "telegram_checkpoint_interval_ms": 3000,
  "max_concurrency": 1,
  "max_agent_ms": 1800000,
  "max_check_ms": 120000,
  "max_review_ms": 1800000,
  "max_review_turns": 60,
  "openrouter": {
    "model": "openai/gpt-5-mini",
    "max_rounds": 14,
    "max_output_tokens": 2048
  },
  "jev": {
    "enabled": false,
    "provider": "openrouter",
    "model": "typesafe/jev-1.14",
    "ssm_parameter": "/fixture/jev"
  },
  "claude_intent": {
    "enabled": false,
    "provider": "openrouter",
    "model": "anthropic/claude-haiku-5.5",
    "timeout_ms": 16000,
    "ssm_parameter": "/fixture/intent"
  },
  "github_wrapper": null
};
export const legacyPlanText = "{\"id\":\"legacy-plan\",\"goalId\":\"legacy-goal\",\"revision\":1,\"nodes\":[{\"id\":\"review\",\"kind\":\"review\",\"repository\":\"be\",\"review\":{\"baseRef\":\"develop\",\"headSha\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}]}";
export const legacyVectors = [
  {
    "algorithm": 1,
    "sourceDigest": null,
    "runtimeDigest": "057a5420edb3cc9e51f8cdfe207e8b2ee85189ef64e9368de215c08ec5ee5e37",
    "manifestText": "{\"acceptUnconfinedChecks\":false,\"repositories\":{\"be\":{\"github\":\"example-org/example-be\",\"path\":\"/srv/scrubbed/be\",\"baseRef\":\"develop\",\"baseSha\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"roleId\":\"backend-engineer\",\"allowedPathsDigest\":\"030d88822e1a43592fbeeb289db3b343eb2b734b5b3143409a6fff87f35aebbc\",\"checksDigest\":\"6ea8bde03abee12f0e0b73a491c007dc36a8e551c6bd4dba086fa3859dad0912\",\"contractArtifactsDigest\":\"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\",\"contractChecksDigest\":\"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\",\"modelPolicyDigest\":\"d79a16083ef6e9b1173930b5b461d9988f1fff2a37a98e51214e88d96fe70f06\",\"reviewer\":{\"provider\":\"claude\",\"model\":null,\"modelSource\":\"cli-default\"},\"risk\":\"low\",\"limits\":{\"maxAgentMs\":1800000,\"maxCheckMs\":120000,\"maxReviewMs\":1800000,\"maxReviewTurns\":60}}},\"runtimeSource\":\"ssm\",\"runtimeContentDigest\":\"057a5420edb3cc9e51f8cdfe207e8b2ee85189ef64e9368de215c08ec5ee5e37\",\"allowedAgents\":[\"codex\"],\"jev\":{\"enabled\":false,\"maxCalls\":10,\"timeoutMs\":12000},\"limits\":{\"maxConcurrency\":1,\"maxAgentMs\":1800000,\"maxCheckMs\":120000,\"maxReviewMs\":1800000,\"maxReviewTurns\":60}}",
    "approvalDigest": "df0ef7bbd3d400a99e82206a9bfe7bef803406d72444b4694dff89c9775e783f"
  },
  {
    "algorithm": 1,
    "sourceDigest": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "runtimeDigest": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "manifestText": "{\"acceptUnconfinedChecks\":false,\"repositories\":{\"be\":{\"github\":\"example-org/example-be\",\"path\":\"/srv/scrubbed/be\",\"baseRef\":\"develop\",\"baseSha\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"roleId\":\"backend-engineer\",\"allowedPathsDigest\":\"030d88822e1a43592fbeeb289db3b343eb2b734b5b3143409a6fff87f35aebbc\",\"checksDigest\":\"6ea8bde03abee12f0e0b73a491c007dc36a8e551c6bd4dba086fa3859dad0912\",\"contractArtifactsDigest\":\"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\",\"contractChecksDigest\":\"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\",\"modelPolicyDigest\":\"d79a16083ef6e9b1173930b5b461d9988f1fff2a37a98e51214e88d96fe70f06\",\"reviewer\":{\"provider\":\"claude\",\"model\":null,\"modelSource\":\"cli-default\"},\"risk\":\"low\",\"limits\":{\"maxAgentMs\":1800000,\"maxCheckMs\":120000,\"maxReviewMs\":1800000,\"maxReviewTurns\":60}}},\"runtimeSource\":\"file:/fixture/runtime.json\",\"runtimeContentDigest\":\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\",\"allowedAgents\":[\"codex\"],\"jev\":{\"enabled\":false,\"maxCalls\":10,\"timeoutMs\":12000},\"limits\":{\"maxConcurrency\":1,\"maxAgentMs\":1800000,\"maxCheckMs\":120000,\"maxReviewMs\":1800000,\"maxReviewTurns\":60}}",
    "approvalDigest": "8ca05271f04567621e5b74e30be2804c2f6273d0007996b1b43ff19e3eb13089"
  },
  {
    "algorithm": 2,
    "sourceDigest": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "runtimeDigest": "45127c3199162824b7b3f74ddb122ebc6cd1ed6f9a32654bfb832fc15f25a44b",
    "manifestText": "{\"acceptUnconfinedChecks\":false,\"repositories\":{\"be\":{\"github\":\"example-org/example-be\",\"path\":\"/srv/scrubbed/be\",\"baseRef\":\"develop\",\"baseSha\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"roleId\":\"backend-engineer\",\"allowedPathsDigest\":\"030d88822e1a43592fbeeb289db3b343eb2b734b5b3143409a6fff87f35aebbc\",\"checksDigest\":\"6ea8bde03abee12f0e0b73a491c007dc36a8e551c6bd4dba086fa3859dad0912\",\"contractArtifactsDigest\":\"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\",\"contractChecksDigest\":\"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\",\"modelPolicyDigest\":\"d79a16083ef6e9b1173930b5b461d9988f1fff2a37a98e51214e88d96fe70f06\",\"reviewer\":{\"provider\":\"claude\",\"model\":null,\"modelSource\":\"cli-default\"},\"risk\":\"low\",\"limits\":{\"maxAgentMs\":1800000,\"maxCheckMs\":120000,\"maxReviewMs\":1800000,\"maxReviewTurns\":60}}},\"runtimeSource\":\"ssm\",\"runtimeDigestVersion\":2,\"runtimeContentDigest\":\"45127c3199162824b7b3f74ddb122ebc6cd1ed6f9a32654bfb832fc15f25a44b\",\"allowedAgents\":[\"codex\"],\"jev\":{\"enabled\":false,\"maxCalls\":10,\"timeoutMs\":12000},\"limits\":{\"maxConcurrency\":1,\"maxAgentMs\":1800000,\"maxCheckMs\":120000,\"maxReviewMs\":1800000,\"maxReviewTurns\":60}}",
    "approvalDigest": "7480f88f1d38420fc698aa600af9ba1d9a06ae9435bf51b71ae48fc44194a051"
  }
];
