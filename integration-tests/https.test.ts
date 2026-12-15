import { readFileSync } from "fs";
import * as http from "http";
import * as https from "https";
import { AddressInfo } from "net";
import * as path from "path";
import jwt from "jsonwebtoken";
import supertest from "supertest";
import { MockLogger } from "../src/__tests__/mockLogger";
import { newMockCognitoService } from "../src/__tests__/mockCognitoService";
import { newMockUserPoolService } from "../src/__tests__/mockUserPoolService";
import * as TDB from "../src/__tests__/testDataBuilder";
import { createServer } from "../src";

// Self-signed for CN=localhost, valid for 100 years so that it does not expire
// under the test suite: openssl req -x509 -newkey rsa:2048 -nodes -sha256
// -days 36500 -subj "/CN=localhost"
const tls = {
  cert: readFileSync(path.join(__dirname, "fixtures", "tls-cert.pem")),
  key: readFileSync(path.join(__dirname, "fixtures", "tls-key.pem")),
};

interface Response {
  status: number;
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
}

const request = (
  url: string,
  options: https.RequestOptions = {},
  body?: string
): Promise<Response> =>
  new Promise((resolve, reject) => {
    const req = https.request(
      url,
      { rejectUnauthorized: false, ...options },
      (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, body: JSON.parse(data) })
        );
      }
    );
    req.on("error", reject);
    if (body) {
      req.write(body);
    }
    req.end();
  });

describe("HTTPS", () => {
  const userPool = newMockUserPoolService({ Id: "test-pool" });
  const cognito = newMockCognitoService(userPool);
  const client = TDB.appClient({ UserPoolId: "test-pool" });
  const user = TDB.user({
    Username: "jdoe",
    Attributes: [
      { Name: "sub", Value: "sub-1" },
      { Name: "email", Value: "jdoe@example.com" },
    ],
  });
  const tokenRequest = new URLSearchParams({
    grant_type: "password",
    client_id: client.ClientId,
    username: "jdoe",
    password: "irrelevant",
  }).toString();

  beforeEach(() => {
    cognito.getAppClient.mockResolvedValue(client);
    userPool.getUserByUsername.mockResolvedValue(user);
    userPool.listUsers.mockResolvedValue([user]);
  });

  describe("started with a certificate and key", () => {
    let server: http.Server | https.Server;
    let base: string;

    beforeEach(async () => {
      server = await createServer(jest.fn(), MockLogger as any, cognito).start({
        hostname: "127.0.0.1",
        port: 0,
        tls,
      });
      base = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
    });

    afterEach(
      () => new Promise<void>((resolve) => server.close(() => resolve()))
    );

    it("answers over TLS", async () => {
      const response = await request(`${base}/health`);

      expect(response.status).toEqual(200);
      expect(response.body).toEqual({ ok: true });
    });

    it("puts https:// into every URL of the openid configuration", async () => {
      const response = await request(
        `${base}/test-pool/.well-known/openid-configuration`
      );

      expect(response.status).toEqual(200);
      expect(response.body.issuer).toEqual(`${base}/test-pool`);
      expect(response.body.jwks_uri).toEqual(
        `${base}/test-pool/.well-known/jwks.json`
      );
      expect(response.body.token_endpoint).toEqual(
        `${base}/test-pool/oauth2/token`
      );
      expect(response.body.userinfo_endpoint).toEqual(
        `${base}/test-pool/oauth2/userinfo`
      );
    });

    it("issues tokens whose issuer starts with https://", async () => {
      const response = await request(
        `${base}/test-pool/oauth2/token`,
        {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
        },
        tokenRequest
      );

      expect(response.status).toEqual(200);
      for (const token of [
        response.body.access_token,
        response.body.id_token,
      ]) {
        expect((jwt.decode(token) as jwt.JwtPayload).iss).toEqual(
          `${base}/test-pool`
        );
      }
    });

    it("accepts its own token at the userinfo endpoint", async () => {
      const token = await request(
        `${base}/test-pool/oauth2/token`,
        {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
        },
        tokenRequest
      );

      const response = await request(`${base}/test-pool/oauth2/userinfo`, {
        headers: { Authorization: `Bearer ${token.body.access_token}` },
      });

      expect(response.status).toEqual(200);
      expect(response.body.sub).toEqual("sub-1");
    });
  });

  describe("started without a certificate", () => {
    it("keeps http:// in the openid configuration and the token issuer", async () => {
      const app = createServer(
        jest.fn(),
        MockLogger as any,
        cognito
      ).application;

      const configuration = await supertest(app).get(
        "/test-pool/.well-known/openid-configuration"
      );
      expect(configuration.body.issuer).toMatch(/^http:\/\/[^/]+\/test-pool$/);

      const token = await supertest(app)
        .post("/test-pool/oauth2/token")
        .type("form")
        .send(tokenRequest);
      expect(token.status).toEqual(200);
      expect((jwt.decode(token.body.id_token) as jwt.JwtPayload).iss).toMatch(
        /^http:\/\/[^/]+\/test-pool$/
      );
    });
  });
});
