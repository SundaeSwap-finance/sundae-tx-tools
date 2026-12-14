import { S3Client, S3File } from "bun";
import { cliContext, runStage1, runStage2, type PipelineContext } from "./pipeline.ts";
import { RunStore, displayPreviousMonth } from "./index.ts";
import { readConfig, applyConfig } from "./config.ts";
import { SecretsManagerClient, GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";
import {
  Transaction,
} from "@blaze-cardano/core";

// The object's text, or undefined if there's no such key. Every other failure
// (no access, bad credentials, network) is thrown, naming the object.
async function readObject(client: S3Client, path: string): Promise<string | undefined> {
  try {
    return await client.file(path).text();
  } catch (e) {
    if (e instanceof Error && e.name == "S3Error" && (e as Error & { code?: string }).code == "NoSuchKey") {
      return undefined;
    }
    throw new Error(`S3 read of ${path} failed`, { cause: e });
  }
}

export function lambdaRunStore(bucket: string): RunStore {
  const client = new S3Client({
    bucket,
  });
  // Region comes from AWS_REGION, which Lambda sets automatically
  const secretsClient = new SecretsManagerClient({});
  return {
    read: async function(path: string) {
      return await readObject(client, path);
    },
    write: async function(path: string, content: string) {
      const s3file: S3File = client.file(path);
      await s3file.write(content, {
        type: "text/plain",
      });
    },
    readJSON: async function(path: string) {
      const text = await readObject(client, path);
      if (text === undefined) {
        return undefined;
      }
      try {
        return JSON.parse(text);
      } catch (e) {
        throw new Error(`${path} in the bucket isn't valid JSON`, { cause: e });
      }
    },
    writeJSON: async function(path: string, record: any) {
      const s3file: S3File = client.file(path);
      await s3file.write(JSON.stringify(record, null, 2) + "\n", {
        type: "application/json",
      });
    },
    readSecret: async function(secretName: string) {
      try {
        const command = new GetSecretValueCommand({
          SecretId: secretName,
        });
        const response = await secretsClient.send(command);
        if (!response.SecretString) {
          throw new Error(`Secret ${secretName} has no string value.`);
        }
        return response.SecretString;
      } catch (e) {
        console.error(`Failed to retrieve secret "${secretName}":`, e);
        throw e;
      }
    },
  };
}

// Lambda approver automatically submits transactions without awaiting approval.
export async function lambdaApprover(): Promise<(tx: Transaction) => Promise<boolean>> {
  return async (tx) => {
    console.log(`${tx.toCbor()}`);
    return true;
  };
}

// The pipeline context and month, from the config in CONFIG_BUCKET
async function lambdaContext(): Promise<{ ctx: PipelineContext, month: string }> {
  let bucket = process.env.CONFIG_BUCKET;
  if (!bucket) {
    throw new Error("CONFIG_BUCKET environment variable is not set");
  }
  let store = lambdaRunStore(bucket);
  let config = await readConfig(store, "config");
  // No command-line overrides in lambda context
  let argv = applyConfig({}, config);
  let month = argv.month ?? displayPreviousMonth(new Date());
  let ctx = await cliContext(argv, config, store, `run-${month}.json`, lambdaApprover);
  return { ctx, month };
}

async function runPipelineStage1(ctx: PipelineContext, month: string) {
  console.log("Running stage 1");
  let tx = await runStage1(ctx, month);
  if (tx) {
    await ctx.store.write("withdrawal", tx.toCbor());
    console.log(`Stage 1 done. Once the co-signer has signed and submitted the generic stake withdrawal, run stage 2.`);
  } else {
    console.log("Stage 1 done. There's no generic stake withdrawal, so run stage 2.");
  }
  console.log("Stage 1 done");
}

async function runPipelineStage2(ctx: PipelineContext, scooperCsv: (() => string) | undefined) {
  console.log("Running stage 2");
  await runStage2(ctx, scooperCsv);
  console.log("Stage 2 done");
}

export default {
  async fetch(request: Request): Promise<Response> {
    console.log("fetch");
    const url = new URL(request.url);
    const path = url.pathname;
    if (request.method == "GET" && path == "/health") {
      return new Response("OK", {
        status: 200,
        headers: {
          "Content-Type": "text/plain",
        },
      });
    } else if (request.method == "POST" && path == "/pipeline1") {
      try {
        let { ctx, month } = await lambdaContext();
        await runPipelineStage1(ctx, month);
        return new Response("Pipeline stage 1 succeeded", {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
          },
        });
      } catch (e) {
        console.error("Pipeline stage 1 failed:", e);
        return new Response("Pipeline stage 1 failed", {
          status: 500,
          headers: {
            "Content-Type": "text/plain",
          },
        });
      }
    } else if (request.method == "POST" && path == "/pipeline2") {
      try {
        let { ctx, month } = await lambdaContext();
        // Uploaded to the bucket before stage 2; only the report step needs
        // it, so a run that already has its report goes on without it
        let csv = await ctx.store.read(`scooper-${month}.csv`);
        await runPipelineStage2(ctx, csv === undefined ? undefined : () => csv);
        return new Response("Pipeline stage 2 succeeded", {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
          },
        });
      } catch (e) {
        console.error("Pipeline stage 2 failed:", e);
        return new Response("Pipeline stage 2 failed", {
          status: 500,
          headers: {
            "Content-Type": "text/plain",
          },
        });
      }
    }
    return new Response("Not found", {
      status: 404,
      headers: {
        "Content-Type": "text/plain",
      },
    });
  }
};
