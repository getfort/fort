"""Local mode (M25e): write the credential to the output secret; never read or list it.
Errors are fixed text: never a body, header, token or the credential."""

import base64
import json
import os
import re
import urllib.request
import uuid

import bootstrap as b

NAMESPACE = uuid.UUID("5c0a8f3e-2b7d-4e61-9a4f-0d3c6b1e7f25")  # fixed: AWS dedups retries by it
STATES = ("provisioning", "staged", "published", "active", "complete")
ID = re.compile(r"[0-9A-Z]{26}")
WHY = {403: "access denied", "AccessDeniedException": "access denied",
       404: "output secret not found", "ResourceNotFoundException": "output secret not found"}


class PublishError(RuntimeError):
    pass


def fail(error=None):
    r = getattr(error, "response", None)
    code = r.get("Error", {}).get("Code") if isinstance(r, dict) else getattr(error, "code", 0)
    if hasattr(error, "close"):
        error.close()
    return PublishError(WHY.get(code, "the write was not confirmed"))


def request_token(principal_id, epoch):
    return str(uuid.uuid5(NAMESPACE, "fort-local-admin:%s:%d" % (principal_id, epoch)))


def credential(d):
    return json.dumps({k: d[k] for k in ("console_url", "expires_at", "temporary_password",
                                         "username")}, sort_keys=True)


class Publisher:
    def publish(self, cfg, credential_json, epoch, principal_id):
        secret, cloud, region = cfg["local"]["output_secret"], cfg["cloud"], cfg["region"]
        if cfg["local"].get("output_secret_cloud") != cloud or not re.fullmatch(
                {"aws": r"arn:aws:secretsmanager:" + re.escape(region) +
                        r":[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+",
                 "gcp": r"projects/[a-z0-9-]+/secrets/[A-Za-z0-9_-]+"}.get(cloud, "$^"), secret):
            raise PublishError("wrong output secret")
        if cloud == "aws":
            token = request_token(principal_id, epoch)
            try:
                import boto3
                from botocore.config import Config
                done = boto3.client("secretsmanager", region_name=region, config=Config(
                    connect_timeout=5, read_timeout=30, retries={"total_max_attempts": 3})
                ).put_secret_value(SecretId=secret, SecretString=credential_json,
                                   ClientRequestToken=token)
            except Exception as e:
                raise fail(e) from None
            if done.get("VersionId") != token:
                raise fail()
            return
        data = base64.b64encode(credential_json.encode()).decode()
        try:
            with b.open_url(urllib.request.Request(
                    "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
                    headers={"Metadata-Flavor": "Google"})) as r:
                token = json.loads(r.read(65537))["access_token"]
            with b.open_url(urllib.request.Request(
                    "https://secretmanager.googleapis.com/v1/" + secret + ":addVersion",
                    data=json.dumps({"payload": {"data": data}}).encode(), method="POST",
                    headers={"Authorization": "Bearer " + token,
                             "Content-Type": "application/json"})) as r:
                name = str(json.loads(r.read(65537)).get("name"))
        except Exception as e:
            raise fail(e) from None
        if not re.fullmatch("projects/[^/]+/secrets/" + secret.split("/")[3] + "/versions/[0-9]+",
                            name):
            raise fail()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable(path, text):  # the rename itself survives a power cut too
    b.atomic(path, text)
    sync_dir(path.parent)


class Progress:
    def __init__(self, path, resource):
        self.path, self.resource = path, resource

    def load(self):
        if not os.path.lexists(self.path):
            return None, "", None
        r = {} if self.path.is_symlink() else json.loads(self.path.read_text())
        state, pid, epoch = r.get("state"), r.get("principal_id"), r.get("epoch")
        if state not in STATES or r.get("resource") != self.resource or state in STATES[1:4] and not (
                ID.fullmatch(str(pid)) and type(epoch) is int and epoch > 0):
            raise RuntimeError("invalid delivery record")
        return state, pid, epoch

    def save(self, state, principal_id="", epoch=None):
        durable(self.path, json.dumps({"state": state, "principal_id": principal_id,
                                        "epoch": epoch, "resource": self.resource}))
