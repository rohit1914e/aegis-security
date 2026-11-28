import nodemailer, { type Transporter } from "nodemailer";
import { db } from "@/lib/db";

let transporter: Transporter | null | undefined;

function getTransporter(): Transporter | null {
  if (transporter !== undefined) return transporter;
  const url = process.env.SMTP_URL;
  transporter = url ? nodemailer.createTransport(url) : null;
  return transporter;
}

export type OutgoingEmail = {
  workspaceId: string | null;
  to: string;
  subject: string;
  body: string;
  /** Secrets (like invitation tokens) to strip from the stored copy. The sent email keeps them. */
  redact?: string[];
};

/**
 * Sends an email and records it in the outbox. Without SMTP configured the
 * message is recorded as LOGGED (visible under Settings > Email outbox) instead
 * of pretending it was delivered. Never throws: a mail failure must not undo a scan.
 */
export async function sendEmail(email: OutgoingEmail): Promise<void> {
  const t = getTransporter();
  let status: "SENT" | "LOGGED" | "FAILED" = "LOGGED";
  let error: string | null = null;

  if (t) {
    try {
      await t.sendMail({ from: process.env.EMAIL_FROM ?? "Aegis <alerts@localhost>", to: email.to, subject: email.subject, text: email.body });
      status = "SENT";
    } catch (e) {
      status = "FAILED";
      error = e instanceof Error ? e.message.slice(0, 500) : "Unknown error";
    }
  } else if (process.env.NODE_ENV !== "test") {
    console.info(`[email:logged] to=${email.to} subject="${email.subject}"`);
  }

  try {
    await db.emailMessage.create({
      data: {
        workspaceId: email.workspaceId,
        to: email.to,
        subject: email.subject.slice(0, 300),
        body: (email.redact ?? []).reduce((text, secret) => text.split(secret).join("[private link]"), email.body).slice(0, 20_000),
        status,
        error,
      },
    });
  } catch (e) {
    console.error("[email] could not record outbox row", e);
  }
}

/** True only when real delivery is configured, so the UI never claims an email was sent when it wasn't. */
export function emailEnabled(): boolean {
  return Boolean(process.env.SMTP_URL);
}

export function appUrl(): string {
  return (process.env.APP_URL ?? "http://localhost:3150").replace(/\/$/, "");
}
