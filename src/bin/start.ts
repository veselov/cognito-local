#!/usr/bin/env node

import { createDefaultServer } from "../server";
import { tlsFromEnvironment } from "../server/tls";
import Pino from "pino";
import PinoPretty from "pino-pretty";

const logger = Pino(
  {
    level: process.env.DEBUG ? "debug" : "info",
  },
  PinoPretty({
    colorize: true,
    ignore: "pid,name,hostname",
    singleLine: true,
    messageFormat: (log, messageKey) =>
      `${log["reqId"] ?? "NONE"} ${log["target"] ?? "NONE"} ${log[messageKey]}`,
  }) as any // eslint-disable-line @typescript-eslint/no-explicit-any
);

let scheme = "http";

createDefaultServer(logger)
  .then((server) => {
    const hostname = process.env.HOST ?? "localhost";
    const port = parseInt(process.env.PORT ?? "9229", 10);
    const tls = tlsFromEnvironment(process.env);
    if (tls) {
      scheme = "https";
    }
    return server.start({ hostname, port, tls });
  })
  .then((httpServer) => {
    const address = httpServer.address();
    if (!address) {
      throw new Error("Server started without address");
    }
    const url =
      typeof address === "string"
        ? address
        : `${address.address}:${address.port}`;

    logger.info(`Cognito Local running on ${scheme}://${url}`);
  })
  .catch((err) => {
    logger.error(err);
    process.exit(1);
  });
