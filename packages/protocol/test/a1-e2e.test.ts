import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  createCreatorProofDraft,
  createCreatorProofPolicy,
  signCreatorProof,
} from "@home/creator-proof";
import {
  createEd25519Signer,
  type IdentityKeyMaterial,
} from "@home/identity-core";
import { IdentityRegistry, LocalJsonStore } from "../src/index.js";

describe("A1 identity and trust flow", () => {
  it("requires a verified creator proof only when the opt-in policy is used", async () => {
    const dir = await mkdtemp(join(tmpdir(), "home-a1-e2e-"));
    const registry = new IdentityRegistry(new LocalJsonStore(dir));

    try {
      const { rootKey } = await registry.createIdentity("creator@home");
      const agent = await registry.registerAgent("creator@home", {
        id: "agent@creator",
        allowedCapabilities: ["email:draft"],
        deniedCapabilities: [],
      });
      const token = await registry.issueCapabilityToken("creator@home", {
        subject: agent.agent.id,
        permissions: ["email:draft"],
        ttlSeconds: 3600,
      });
      const request = await registry.signRequest("creator@home", {
        actor: agent.agent.id,
        issuer: "creator@home",
        capabilityToken: token,
        method: "POST",
        path: "/emails/draft",
        body: { subject: "A1", message: "Proof-aware routing" },
      });
      const signingKey: IdentityKeyMaterial = {
        id: rootKey.id,
        algorithm: "Ed25519",
        encoding: "spki-der-base64",
        publicKey: rootKey.publicKey,
        purpose: rootKey.purpose,
        status: rootKey.status,
        createdAt: rootKey.createdAt,
      };
      const proof = await signCreatorProof(
        createCreatorProofDraft({
          version: "a1",
          id: "creator-proof-1",
          issuer: "creator@home",
          subject: agent.agent.id,
          claims: [{ type: "creator.control", value: true }],
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        }),
        createEd25519Signer({
          keyId: rootKey.id,
          privateKey: rootKey.privateKey,
        }),
      );
      const policy = createCreatorProofPolicy({
        trustAnchors: [{ issuer: "creator@home", key: signingKey }],
      });

      await expect(
        registry.verifyRequest("creator@home", request, {
          body: { subject: "A1", message: "Proof-aware routing" },
          policyHooks: [policy],
        }),
      ).resolves.toMatchObject({
        ok: false,
        code: "creator_proof_required",
      });

      await expect(
        registry.verifyRequest("creator@home", request, {
          body: { subject: "A1", message: "Proof-aware routing" },
          policyHooks: [policy],
          policyContext: { creatorProof: proof },
        }),
      ).resolves.toMatchObject({ ok: true });

      await registry.createIdentity("other@home");
      const otherAgent = await registry.registerAgent("other@home", {
        id: agent.agent.id,
        allowedCapabilities: ["email:draft"],
        deniedCapabilities: [],
      });
      const otherToken = await registry.issueCapabilityToken("other@home", {
        subject: otherAgent.agent.id,
        permissions: ["email:draft"],
        ttlSeconds: 3600,
      });
      const otherRequest = await registry.signRequest("other@home", {
        actor: otherAgent.agent.id,
        issuer: "other@home",
        capabilityToken: otherToken,
        method: "POST",
        path: "/emails/draft",
        body: { subject: "A1", message: "Proof-aware routing" },
      });
      await expect(
        registry.verifyRequest("other@home", otherRequest, {
          body: { subject: "A1", message: "Proof-aware routing" },
          policyHooks: [policy],
          policyContext: { creatorProof: proof },
        }),
      ).resolves.toMatchObject({ ok: false, code: "creator_proof_invalid" });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
