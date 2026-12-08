import { clientKey, errorResponse, jsonResponse, readJsonBody } from "../../../../server/submit/http.ts";
import { getSubmitService } from "../../../../server/submit/instance.ts";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request): Promise<Response> {
  try {
    const body = await readJsonBody(request);
    const service = await getSubmitService();
    return jsonResponse(await service.prepareBlob(body, clientKey(request.headers, process.env.SUBMIT_CLIENT_IP_HEADER)));
  } catch (err) {
    return errorResponse(err);
  }
}
