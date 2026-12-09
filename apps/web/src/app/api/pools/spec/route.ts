import { getSpecPublishService } from "../../../../server/pools/instance.ts";
import { clientKey, errorResponse, jsonResponse, readJsonBody } from "../../../../server/submit/http.ts";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request): Promise<Response> {
  try {
    const body = await readJsonBody(request);
    const service = getSpecPublishService();
    return jsonResponse(await service.publish(body, clientKey(request.headers, process.env.SUBMIT_CLIENT_IP_HEADER)));
  } catch (err) {
    return errorResponse(err);
  }
}
