import { S3Client, S3File } from "bun";
import { cliContext, runStage1, runStage2, type PipelineContext } from "./pipeline.ts";
import { RunStore, displayPreviousMonth } from "./index.ts";
import { readConfig, applyConfig } from "./config.ts";
import { SecretsManagerClient, GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";
import {
  Transaction,
} from "@blaze-cardano/core";

export function lambdaRunStore(bucket: string): RunStore {
  const client = new S3Client({
    bucket,
  });
  // Region comes from AWS_REGION, which Lambda sets automatically
  const secretsClient = new SecretsManagerClient({});
  return {
    read: async function(path: string) {
      const s3file: S3File = client.file(path);
      try {
        const text = await s3file.text();
        return text;
      } catch (e) {
        console.log(e instanceof Error ? e.stack : e);
        return undefined;
      }
    },
    write: async function(path: string, content: string) {
      const s3file: S3File = client.file(path);
      await s3file.write(content, {
        type: "text/plain",
      });
    },
    readJSON: async function(path: string) {
      const s3file: S3File = client.file(path);
      try {
        const json = await s3file.json();
        return json;
      } catch (e) {
        console.log(e instanceof Error ? e.stack : e);
        return undefined;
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
    ctx.store.write("withdrawal", tx.toCbor());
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
        console.log(e instanceof Error ? e.stack : e);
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
        console.log(e instanceof Error ? e.stack : e);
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
