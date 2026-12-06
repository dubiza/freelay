import {
  createExecutionContext,
  createMessageBatch,
  getQueueResult,
} from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { handleBounceQueue } from "../src/services/bounce-handler";
import { signUnsubscribeToken } from "../src/services/crypto";
import type { CloudflareEmailEvent } from "../src/types";
import { createMockEmailSender } from "./fixtures/mime-messages";

const BASE_URL = "https://freelay.example.com";

async function createAlias(localPart: string): Promise<{ id: string; email: string }> {
  const res = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ local_part: localPart }),
  });
  expect(res.status).toBe(201);
  const { alias } = (await res.json()) as { alias: { id: string; email: string } };
  return alias;
}

describe("RFC 8058 1-Click Unsubscribe & Bounce/Complaint Queue Handler", () => {
  describe("RFC 8058 Unsubscribe (/api/unsubscribe/:token)", () => {
    it("renders confirmation HTML on GET without mutating alias state, then mutes on POST", async () => {
      const alias = await createAlias("newsletter");
      const token = await signUnsubscribeToken(env.ADMIN_API_KEY, alias.id);

      // GET must NOT disable the alias (link-scanner/prefetcher safe)
      const getRes = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${token}`);
      expect(getRes.status).toBe(200);
      expect(getRes.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
      expect(getRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
      const html = await getRes.text();
      expect(html).toContain("Mute Email Alias");
      expect(html).toContain(alias.email);
      expect(html).toContain(`<form method="POST" action="/api/unsubscribe/${token}">`);

      const rowAfterGet = await env.DB.prepare("SELECT enabled FROM aliases WHERE id = ?")
        .bind(alias.id)
        .first<{ enabled: number }>();
      expect(rowAfterGet?.enabled).toBe(1);

      // POST without session cookie or Origin disables the alias (RFC 8058 server-to-server)
      const postRes = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${token}`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: "List-Unsubscribe=One-Click",
      });
      expect(postRes.status).toBe(200);
      expect(await postRes.json()).toEqual({ ok: true, muted: true });

      const rowAfterPost = await env.DB.prepare("SELECT enabled FROM aliases WHERE id = ?")
        .bind(alias.id)
        .first<{ enabled: number }>();
      expect(rowAfterPost?.enabled).toBe(0);

      // Idempotent second POST remains 200
      const postAgain = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${token}`, {
        method: "POST",
      });
      expect(postAgain.status).toBe(200);
      expect(await postAgain.json()).toEqual({ ok: true, muted: true });
    });

    it("rejects tampered HMAC tokens with 403 and deleted aliases with 404", async () => {
      const alias = await createAlias("tampercheck");
      const token = await signUnsubscribeToken(env.ADMIN_API_KEY, alias.id);
      const tampered = `${token.slice(0, -4)}dead`;

      const badGet = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${tampered}`);
      expect(badGet.status).toBe(403);

      const badPost = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${tampered}`, {
        method: "POST",
      });
      expect(badPost.status).toBe(403);

      // Delete alias -> valid HMAC now returns 404
      await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${alias.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      });

      const missingGet = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${token}`);
      expect(missingGet.status).toBe(404);

      const missingPost = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${token}`, {
        method: "POST",
      });
      expect(missingPost.status).toBe(404);
    });
  });

  describe("Flow C: Bounce & complaint queue consumer", () => {
    it("sends bounce and complaint DSN alerts to OWNER_EMAIL with X-Relay-Processed: bounce-alert and acks messages", async () => {
      const events: CloudflareEmailEvent[] = [
        {
          type: "cf.email.sending.message.bounced",
          payload: {
            sender: "vendor@mail.example.com",
            recipient: "deadbox@vendor.example.org",
            subject: "Re: Order #42",
            delivery: {
              smtpStatusCode: "550",
              smtpEnhancedStatusCode: "5.1.1",
              smtpResponse: "User unknown",
            },
            bounce: {
              type: "hard",
              reason: "550 5.1.1 Mailbox does not exist",
            },
          },
          metadata: { eventTimestamp: "2026-12-06T01:00:00.000Z" },
        },
        {
          type: "cf.email.sending.message.complained",
          payload: {
            sender: "promo@mail.example.com",
            recipient: "reporter@partner.example.org",
            subject: "Feedback",
            bounce: {
              reason: "Recipient marked message as spam",
            },
          },
          metadata: { eventTimestamp: "2026-12-06T01:05:00.000Z" },
        },
      ];

      const batch = createMessageBatch<CloudflareEmailEvent>("email-events", [
        { id: "msg-bounce-1", timestamp: new Date(), attempts: 1, body: events[0] },
        { id: "msg-complaint-1", timestamp: new Date(), attempts: 1, body: events[1] },
      ]);
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleBounceQueue(batch, env, ctx, mock.sender);
      const queueRes = await getQueueResult(batch, ctx);

      expect(queueRes.explicitAcks).toEqual(["msg-bounce-1", "msg-complaint-1"]);
      expect(queueRes.retryMessages).toEqual([]);
      expect(mock.sent).toHaveLength(2);

      const bounceAlert = mock.sent[0];
      expect(bounceAlert.from).toEqual({
        email: "bounce-alert@mail.example.com",
        name: "freelay Delivery Alert",
      });
      expect(bounceAlert.to).toBe(env.OWNER_EMAIL);
      expect(bounceAlert.subject).toBe("[Delivery Failed] deadbox@vendor.example.org");
      expect(bounceAlert.headers?.["X-Relay-Processed"]).toBe("bounce-alert");
      expect(bounceAlert.text).toContain("Hard Bounce");
      expect(bounceAlert.text).toContain("vendor@mail.example.com");
      expect(bounceAlert.text).toContain("550 5.1.1 Mailbox does not exist");
      expect(bounceAlert.html).toContain("550 5.1.1");

      const complaintAlert = mock.sent[1];
      expect(complaintAlert.subject).toBe("[Delivery Failed] reporter@partner.example.org");
      expect(complaintAlert.text).toContain("Spam Complaint");
      expect(complaintAlert.headers?.["X-Relay-Processed"]).toBe("bounce-alert");
    });

    it("enforces loop guards (OWNER_EMAIL, bounce-alert@, missing recipient) and ignores non-bounce events", async () => {
      const batch = createMessageBatch<CloudflareEmailEvent>("email-events", [
        {
          id: "loop-owner-variant",
          timestamp: new Date(),
          attempts: 1,
          body: {
            type: "cf.email.sending.message.bounced",
            payload: {
              sender: "ra_abc@mail.example.com",
              recipient: "o.w.n.e.r+bounce@googlemail.com",
              subject: "Inbound relay bounce",
            },
          },
        },
        {
          id: "loop-bounce-alert-sender",
          timestamp: new Date(),
          attempts: 1,
          body: {
            type: "cf.email.sending.message.bounced",
            payload: {
              sender: "bounce-alert@mail.example.com",
              recipient: "someone@external.example",
            },
          },
        },
        {
          id: "missing-recipient",
          timestamp: new Date(),
          attempts: 1,
          body: {
            type: "cf.email.sending.message.bounced",
            payload: {
              sender: "vendor@mail.example.com",
            },
          },
        },
        {
          id: "delivered-ignored",
          timestamp: new Date(),
          attempts: 1,
          body: {
            type: "cf.email.sending.message.delivered",
            payload: {
              sender: "vendor@mail.example.com",
              recipient: "customer@vendor.example.org",
            },
          },
        },
      ]);

      // Also exercise default worker queue() export for loop-guard/ignored events
      const ctx = createExecutionContext();
      await worker.queue(batch, env, ctx);
      const queueRes = await getQueueResult(batch, ctx);

      expect(queueRes.explicitAcks).toEqual([
        "loop-owner-variant",
        "loop-bounce-alert-sender",
        "missing-recipient",
        "delivered-ignored",
      ]);
      expect(queueRes.retryMessages).toEqual([]);
    });

    it("retries the queue message on transient EmailSender failure", async () => {
      const batch = createMessageBatch<CloudflareEmailEvent>("email-events", [
        {
          id: "transient-fail-1",
          timestamp: new Date(),
          attempts: 1,
          body: {
            type: "cf.email.sending.message.bounced",
            payload: {
              sender: "vendor@mail.example.com",
              recipient: "tempfail@vendor.example.org",
              bounce: { type: "soft", reason: "421 Try again later" },
            },
          },
        },
      ]);

      const mock = createMockEmailSender(() => {
        throw new Error("Transient Email Binding Outage");
      });
      const ctx = createExecutionContext();

      await handleBounceQueue(batch, env, ctx, mock.sender);
      const queueRes = await getQueueResult(batch, ctx);

      expect(mock.sent).toHaveLength(1);
      expect(queueRes.explicitAcks).toEqual([]);
      expect(queueRes.retryMessages).toEqual([{ msgId: "transient-fail-1" }]);
    });
  });
});
