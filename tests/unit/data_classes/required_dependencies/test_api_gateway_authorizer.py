from __future__ import annotations

import pytest

from aws_lambda_powertools.utilities.data_classes.api_gateway_authorizer_event import (
    DENY_ALL_RESPONSE,
    APIGatewayAuthorizerResponse,
    APIGatewayAuthorizerTokenEvent,
    HttpVerb,
    parse_api_gateway_arn,
)


@pytest.fixture
def builder():
    return APIGatewayAuthorizerResponse("foo", "us-west-1", "123456789", "fantom", "dev")


def test_authorizer_response_no_statement(builder: APIGatewayAuthorizerResponse):
    # GIVEN a builder with no statements
    with pytest.raises(ValueError) as ex:
        # WHEN calling build
        builder.asdict()

    # THEN raise a name error for not statements
    assert str(ex.value) == "No statements defined for the policy"


def test_authorizer_response_invalid_verb(builder: APIGatewayAuthorizerResponse):
    with pytest.raises(ValueError, match="Invalid HTTP verb: 'INVALID'"):
        # GIVEN an invalid http_method
        # WHEN calling deny_method
        builder.deny_route(http_method="INVALID", resource="foo")


def test_authorizer_response_invalid_resource(builder: APIGatewayAuthorizerResponse):
    with pytest.raises(ValueError, match=r"Invalid resource path: \$."):
        # GIVEN an invalid resource path "$"
        # WHEN calling deny_method
        builder.deny_route(http_method=HttpVerb.GET.value, resource="$")


def test_authorizer_response_allow_all_routes_with_context():
    arn = "arn:aws:execute-api:us-west-1:123456789:fantom/dev/GET/foo"
    builder = APIGatewayAuthorizerResponse.from_route_arn(arn, principal_id="foo", context={"name": "Foo"})
    builder.allow_all_routes()
    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/*/*"],
                },
            ],
        },
        "context": {"name": "Foo"},
    }


def test_authorizer_response_allow_all_routes_with_usage_identifier_key():
    arn = "arn:aws:execute-api:us-east-1:1111111111:api/dev/ANY/y"
    builder = APIGatewayAuthorizerResponse.from_route_arn(arn, principal_id="cow", usage_identifier_key="key")
    builder.allow_all_routes()
    assert builder.asdict() == {
        "principalId": "cow",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": ["arn:aws:execute-api:us-east-1:1111111111:api/dev/*/*"],
                },
            ],
        },
        "usageIdentifierKey": "key",
    }


def test_authorizer_response_deny_all_routes(builder: APIGatewayAuthorizerResponse):
    builder.deny_all_routes()
    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Deny",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/*/*"],
                },
            ],
        },
    }


def test_authorizer_response_allow_route(builder: APIGatewayAuthorizerResponse):
    builder.allow_route(http_method=HttpVerb.GET.value, resource="/foo")
    assert builder.asdict() == {
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/GET/foo"],
                },
            ],
        },
        "principalId": "foo",
    }


def test_authorizer_response_deny_route(builder: APIGatewayAuthorizerResponse):
    builder.deny_route(http_method=HttpVerb.PUT.value, resource="foo")
    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Deny",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/PUT/foo"],
                },
            ],
        },
    }


def test_authorizer_response_deny_route_all_methods(builder: APIGatewayAuthorizerResponse):
    builder.allow_all_routes()
    builder.deny_route(http_method="ALL", resource="/admin/*")

    assert builder.asdict()["policyDocument"]["Statement"] == [
        {
            "Action": "execute-api:Invoke",
            "Effect": "Allow",
            "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/*/*"],
        },
        {
            "Action": "execute-api:Invoke",
            "Effect": "Deny",
            "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/*/admin/*"],
        },
    ]


def test_authorizer_response_allow_route_with_conditions(builder: APIGatewayAuthorizerResponse):
    condition = {"StringEquals": {"method.request.header.Content-Type": "text/html"}}
    builder.allow_route(
        http_method=HttpVerb.POST.value,
        resource="/foo",
        conditions=[condition],
    )
    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/POST/foo"],
                    "Condition": [{"StringEquals": {"method.request.header.Content-Type": "text/html"}}],
                },
            ],
        },
    }


def test_authorizer_response_deny_route_with_conditions(builder: APIGatewayAuthorizerResponse):
    condition = {"StringEquals": {"method.request.header.Content-Type": "application/json"}}
    builder.deny_route(http_method=HttpVerb.POST.value, resource="/foo", conditions=[condition])
    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Deny",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/POST/foo"],
                    "Condition": [{"StringEquals": {"method.request.header.Content-Type": "application/json"}}],
                },
            ],
        },
    }


def test_deny_all():
    # CHECK we always explicitly deny all
    statements = DENY_ALL_RESPONSE["policyDocument"]["Statement"]
    assert len(statements) == 1
    assert statements[0] == {
        "Action": "execute-api:Invoke",
        "Effect": "Deny",
        "Resource": ["*"],
    }


def test_authorizer_response_allow_route_with_underscore(builder: APIGatewayAuthorizerResponse):
    builder.allow_route(http_method="GET", resource="/has_underscore")
    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/GET/has_underscore"],
                },
            ],
        },
    }


def test_authorizer_response_allow_route_with_proxy_plus(builder: APIGatewayAuthorizerResponse):
    builder.allow_route(http_method="GET", resource="/{proxy+}")
    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/GET/{proxy+}"],
                },
            ],
        },
    }


def test_authorizer_response_allow_route_with_path_parameter(builder: APIGatewayAuthorizerResponse):
    builder.allow_route(http_method="GET", resource="/users/{user_id}")
    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/GET/users/{user_id}"],
                },
            ],
        },
    }


def test_parse_api_gateway_arn_with_resource():
    mock_event = {
        "type": "TOKEN",
        "methodArn": "arn:aws:execute-api:us-east-2:1234567890:abcd1234/latest/GET/path/part/part/1",
        "authorizationToken": "Bearer TOKEN",
    }
    event = APIGatewayAuthorizerTokenEvent(mock_event)
    event_arn = event.parsed_arn
    assert event_arn.resource == "path/part/part/1"

    authorizer_policy = APIGatewayAuthorizerResponse(
        principal_id="fooPrinciple",
        region=event_arn.region,
        aws_account_id=event_arn.aws_account_id,
        api_id=event_arn.api_id,
        stage=event_arn.stage,
    )
    authorizer_policy.allow_route(http_method=event_arn.http_method, resource=event_arn.resource)
    response = authorizer_policy.asdict()

    assert mock_event["methodArn"] == response["policyDocument"]["Statement"][0]["Resource"][0]


@pytest.mark.parametrize("partition", ["aws", "aws-cn", "aws-us-gov"])
def test_authorizer_response_from_route_arn_keeps_partition(partition):
    # GIVEN a method ARN from a non-commercial partition
    arn = f"arn:{partition}:execute-api:cn-north-1:123456789012:api123/prod/GET/orders"

    # WHEN the response is built with from_route_arn
    builder = APIGatewayAuthorizerResponse.from_route_arn(arn, principal_id="foo")
    builder.allow_route(http_method="GET", resource="/orders")

    # THEN the policy resource is the ARN API Gateway sent, partition included
    assert builder.asdict()["policyDocument"]["Statement"][0]["Resource"] == [arn]


def test_parse_api_gateway_arn_keeps_colon_in_resource_path():
    # GIVEN a method ARN whose resource path contains a custom-method colon
    arn = "arn:aws:execute-api:us-west-1:123456789012:abc123/prod/POST/v1/models/m1:predict"

    # WHEN the ARN is parsed
    parsed = parse_api_gateway_arn(arn)

    # THEN the full resource path is preserved and the ARN can be rebuilt
    assert parsed.api_id == "abc123"
    assert parsed.stage == "prod"
    assert parsed.http_method == "POST"
    assert parsed.resource == "v1/models/m1:predict"
    assert parsed.arn == arn


@pytest.mark.parametrize(
    ("arn", "expected_resource"),
    [
        (
            "arn:aws:execute-api:us-west-1:123456789012:abc123/prod/POST/v1/models/m1:predict:async",
            "v1/models/m1:predict:async",
        ),
        (
            "arn:aws:execute-api:us-west-1:123456789012:abc123/prod/GET/v1/models/{model_id}:predict",
            "v1/models/{model_id}:predict",
        ),
        (
            "arn:aws:execute-api:us-west-1:123456789012:abc123/prod/GET/v1/models/*:predict",
            "v1/models/*:predict",
        ),
        (
            "arn:aws-us-gov:execute-api:us-gov-west-1:123456789012:abc123/prod/POST/v1/models/m1:predict",
            "v1/models/m1:predict",
        ),
        (
            "arn:aws:execute-api:us-west-1:123456789012:abc123/prod/POST/v1/models/m1:predict/",
            "v1/models/m1:predict/",
        ),
    ],
)
def test_parse_api_gateway_arn_colon_resource_edge_cases(arn: str, expected_resource: str):
    parsed = parse_api_gateway_arn(arn)

    assert parsed.resource == expected_resource
    assert parsed.arn == arn


def test_authorizer_response_allow_route_with_colon(builder: APIGatewayAuthorizerResponse):
    builder.allow_route(http_method="POST", resource="/v1/models/m1:predict")

    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/POST/v1/models/m1:predict"],
                },
            ],
        },
    }


def test_authorizer_response_deny_route_with_colon(builder: APIGatewayAuthorizerResponse):
    builder.deny_route(http_method="POST", resource="/v1/models/m1:predict")

    assert builder.asdict() == {
        "principalId": "foo",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Deny",
                    "Resource": ["arn:aws:execute-api:us-west-1:123456789:fantom/dev/POST/v1/models/m1:predict"],
                },
            ],
        },
    }


@pytest.mark.parametrize(
    "resource",
    [
        "/v1/models/m1:predict",
        "v1/models/m1:predict",
        "/v1/models/m1:predict/",
        "/v1/models/m1:predict:async",
        "/v1/models/{model_id}:predict",
        "/v1/models/*:predict",
    ],
)
def test_authorizer_response_allow_route_colon_resource_edge_cases(
    builder: APIGatewayAuthorizerResponse,
    resource: str,
):
    builder.allow_route(http_method="POST", resource=resource)

    expected_resource = resource.lstrip("/")
    assert builder.asdict()["policyDocument"]["Statement"][0]["Resource"] == [
        f"arn:aws:execute-api:us-west-1:123456789:fantom/dev/POST/{expected_resource}",
    ]


def test_authorizer_response_from_route_arn_with_colon_resource():
    # GIVEN a method ARN with a colon in the resource path
    arn = "arn:aws:execute-api:us-west-1:123456789012:abc123/prod/POST/v1/models/m1:predict"
    parsed = parse_api_gateway_arn(arn)

    # WHEN a policy is built from that ARN and the parsed route is allowed
    builder = APIGatewayAuthorizerResponse.from_route_arn(arn, principal_id="user")
    builder.allow_route(http_method=parsed.http_method, resource=parsed.resource)

    # THEN the policy grants the original method ARN, including the colon
    assert builder.asdict()["policyDocument"]["Statement"][0]["Resource"] == [arn]


@pytest.mark.parametrize("resource", ["$", "/foo bar", "/foo?bar=1", "/foo#bar", ""])
def test_authorizer_response_still_rejects_invalid_resource_paths(
    builder: APIGatewayAuthorizerResponse,
    resource: str,
):
    with pytest.raises(ValueError, match="Invalid resource path"):
        builder.allow_route(http_method="GET", resource=resource)
