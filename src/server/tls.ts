import { readFileSync } from "fs";
import { TlsOptions } from "./server";

/**
 * Reads the TLS certificate chain and private key named by TLS_CERT_FILE and
 * TLS_KEY_FILE, both PEM files. Neither set means plain HTTP; only one set is
 * an error, so that a half-configured server does not start on HTTP.
 */
export const tlsFromEnvironment = (
  env: NodeJS.ProcessEnv,
  readFile: (path: string) => Buffer = readFileSync
): TlsOptions | undefined => {
  const certFile = env.TLS_CERT_FILE;
  const keyFile = env.TLS_KEY_FILE;

  if (!certFile && !keyFile) {
    return undefined;
  }
  if (!certFile || !keyFile) {
    throw new Error("TLS_CERT_FILE and TLS_KEY_FILE must be set together");
  }

  return { cert: readFile(certFile), key: readFile(keyFile) };
};
