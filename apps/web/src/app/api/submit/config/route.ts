import { errorResponse, jsonResponse } from "../../../../server/submit/http.ts";
import { getSubmitService } from "../../../../server/submit/instance.ts";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(): Promise<Response> {
  try {
    const service = await getSubmitService();
    return jsonResponse(service.publicConfig());
  } catch (err) {
    return errorResponse(err);
  }
}
