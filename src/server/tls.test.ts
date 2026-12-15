import { tlsFromEnvironment } from "./tls";

describe("tlsFromEnvironment", () => {
  const readFile = jest.fn();

  // setupTests.ts resets every mock after each test, implementation included.
  beforeEach(() =>
    readFile.mockImplementation((path: string) =>
      Buffer.from(`contents of ${path}`)
    )
  );

  it("returns nothing when neither variable is set", () => {
    expect(tlsFromEnvironment({}, readFile)).toBeUndefined();
    expect(readFile).not.toHaveBeenCalled();
  });

  it("reads the certificate and key when both variables are set", () => {
    const tls = tlsFromEnvironment(
      { TLS_CERT_FILE: "/tls/cert.pem", TLS_KEY_FILE: "/tls/key.pem" },
      readFile
    );

    expect(tls).toEqual({
      cert: Buffer.from("contents of /tls/cert.pem"),
      key: Buffer.from("contents of /tls/key.pem"),
    });
  });

  it.each([
    [{ TLS_CERT_FILE: "/tls/cert.pem" }],
    [{ TLS_KEY_FILE: "/tls/key.pem" }],
  ])("refuses only one of the two variables: %j", (env) => {
    expect(() => tlsFromEnvironment(env, readFile)).toThrow(
      "TLS_CERT_FILE and TLS_KEY_FILE must be set together"
    );
    expect(readFile).not.toHaveBeenCalled();
  });
});
