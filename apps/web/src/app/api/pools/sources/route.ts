import { MAX_SPEC_BYTES } from "@blindpoc/core";
import { MAX_SOURCE_BUNDLE_BYTES } from "../../../../lib/source-bundle.ts";
import { getSpecPublishService } from "../../../../server/pools/instance.ts";
import { clientKey, errorResponse, jsonResponse, readJsonBody } from "../../../../server/submit/http.ts";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// both files travel as JSON strings, and escaping can double their size
const MAX_SOURCES_BODY_CHARS = 2 * (MAX_SOURCE_BUNDLE_BYTES + MAX_SPEC_BYTES) + 1024;

export async function POST(request: Request): Promise<Response> {
  try {
    const body = await readJsonBody(request, MAX_SOURCES_BODY_CHARS);
    return jsonResponse(await getSpecPublishService().publishSources(body, clientKey(request.headers, process.env.SUBMIT_CLIENT_IP_HEADER)));
  } catch (err) {
    return errorResponse(err);
  }
}
