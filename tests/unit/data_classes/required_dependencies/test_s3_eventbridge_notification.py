from __future__ import annotations

import pytest

from aws_lambda_powertools.utilities.data_classes.s3_event import (
    S3EventBridgeNotificationEvent,
)
from tests.functional.utils import load_event


@pytest.mark.parametrize(
    "raw_event",
    [
        pytest.param(load_event("s3EventBridgeNotificationObjectCreatedEvent.json")),
        pytest.param(load_event("s3EventBridgeNotificationObjectDeletedEvent.json")),
        pytest.param(load_event("s3EventBridgeNotificationObjectExpiredEvent.json")),
        pytest.param(load_event("s3EventBridgeNotificationObjectRestoreCompletedEvent.json")),
    ],
    ids=["object_created", "object_deleted", "object_expired", "object_restored"],
)
def test_s3_eventbridge_notification_detail_parsed(raw_event: dict):
    parsed_event = S3EventBridgeNotificationEvent(raw_event)

    assert parsed_event.version == raw_event["version"]
    assert parsed_event.detail.bucket.name == raw_event["detail"]["bucket"]["name"]
    assert parsed_event.detail.deletion_type == raw_event["detail"].get("deletion-type")
    assert parsed_event.detail.destination_access_tier == raw_event["detail"].get("destination-access-tier")
    assert parsed_event.detail.destination_storage_class == raw_event["detail"].get("destination-storage-class")
    assert parsed_event.detail.object.etag == raw_event["detail"]["object"].get("etag", "")
    assert parsed_event.detail.object.key == raw_event["detail"]["object"]["key"]
    assert parsed_event.detail.object.sequencer == raw_event["detail"]["object"]["sequencer"]
    assert parsed_event.detail.object.size == raw_event["detail"]["object"].get("size")
    assert parsed_event.detail.reason == raw_event["detail"].get("reason")
    assert parsed_event.detail.version == raw_event["detail"].get("version")
    assert parsed_event.detail.request_id == raw_event["detail"]["request-id"]
    assert parsed_event.detail.requester == raw_event["detail"]["requester"]
    assert parsed_event.detail.restore_expiry_time == raw_event["detail"].get("restore-expiry-time")
    assert parsed_event.detail.source_ip_address == raw_event["detail"].get("source-ip-address")
    assert parsed_event.detail.source_storage_class == raw_event["detail"].get("source-storage-class")


@pytest.mark.parametrize(
    "key",
    ["a+b.txt", "a%20b.txt", "100%.txt", "folder name/ü (1).txt"],
    ids=["plus", "percent_encoded", "percent", "space_and_non_ascii"],
)
def test_s3_eventbridge_notification_object_key_is_not_url_decoded(key: str):
    # GIVEN an S3 EventBridge event, whose object key isn't URL encoded
    raw_event = load_event("s3EventBridgeNotificationObjectCreatedEvent.json")
    raw_event["detail"]["object"]["key"] = key

    # WHEN it's parsed
    parsed_event = S3EventBridgeNotificationEvent(raw_event)

    # THEN the key is returned unchanged
    assert parsed_event.detail.object.key == key


def test_s3_eventbridge_notification_object_version_id_when_present():
    # GIVEN an S3 EventBridge event that includes an object version-id
    raw_event = load_event("s3EventBridgeNotificationObjectCreatedEvent.json")
    raw_event["detail"]["object"]["version-id"] = "IYV3p45BT0ac8hjHg1houSdS1a.Mro8e"

    # WHEN it's parsed
    parsed_event = S3EventBridgeNotificationEvent(raw_event)

    # THEN the version ID is returned
    assert parsed_event.detail.object.version_id == "IYV3p45BT0ac8hjHg1houSdS1a.Mro8e"


def test_s3_eventbridge_notification_object_version_id_absent_for_unversioned_bucket():
    # GIVEN an S3 EventBridge event for a bucket without versioning (no version-id)
    raw_event = load_event("s3EventBridgeNotificationObjectCreatedEvent.json")
    assert "version-id" not in raw_event["detail"]["object"]

    # WHEN it's parsed
    parsed_event = S3EventBridgeNotificationEvent(raw_event)

    # THEN version_id is None rather than raising KeyError
    assert parsed_event.detail.object.version_id is None


def test_s3_eventbridge_notification_object_version_id_absent_from_minimal_event():
    # GIVEN the minimal unversioned-bucket payload from issue 9103
    event = S3EventBridgeNotificationEvent({"detail": {"object": {"key": "my-key", "size": 5}}})

    # WHEN version_id is accessed
    # THEN it is None rather than raising KeyError
    assert event.detail.object.version_id is None
