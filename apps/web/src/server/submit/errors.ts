/** A refusal the submit API returns to the browser: an HTTP status, a stable code and a short message. */
export class SubmitError extends Error {
  override readonly name = "SubmitError";
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
