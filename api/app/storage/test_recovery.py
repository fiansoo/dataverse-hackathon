"""Offline tests for safe idempotent archive writes."""
import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from minio.error import S3Error

from . import recovery


class Response(io.BytesIO):
    def release_conn(self):
        pass


class FakeClient:
    def __init__(self):
        self.objects = {}
        self.writes = 0

    def get_object(self, bucket, key):
        if key not in self.objects:
            raise S3Error("NoSuchKey", "missing", key, None, None, None)
        return Response(self.objects[key])

    def put_object(self, bucket, key, body, length, **kwargs):
        self.writes += 1
        self.objects[key] = body.read()
        return SimpleNamespace(version_id="v1")

    def stat_object(self, bucket, key):
        return SimpleNamespace(version_id="v1")


class Recovery(unittest.TestCase):
    def test_new_object_is_written(self):
        client = FakeClient()
        self.assertEqual(recovery._ensure_object(client, "key", b"data"), "v1")
        self.assertEqual(client.objects["key"], b"data")
        self.assertEqual(client.writes, 1)

    def test_retry_reuses_identical_object(self):
        client = FakeClient()
        client.objects["key"] = b"data"
        self.assertEqual(recovery._ensure_object(client, "key", b"data"), "v1")
        self.assertEqual(client.writes, 0)

    def test_conflicting_object_is_not_overwritten(self):
        client = FakeClient()
        client.objects["key"] = b"other"
        with self.assertRaises(ValueError):
            recovery._ensure_object(client, "key", b"data")
        self.assertEqual(client.objects["key"], b"other")
        self.assertEqual(client.writes, 0)
