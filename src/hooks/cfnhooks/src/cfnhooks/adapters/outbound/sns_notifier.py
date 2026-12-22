"""Publishes an email to the findings topic, in one attempt."""

from typing import Any

from cfnhooks.application.messages import Email


class SnsNotifier:
    def __init__(self, sns: Any, topic_arn: str) -> None:
        self._sns = sns
        self._topic_arn = topic_arn

    def publish(self, email: Email) -> None:
        if not self._topic_arn:
            raise RuntimeError("no findings topic is configured")
        self._sns.publish(TopicArn=self._topic_arn, Subject=email.subject, Message=email.body)
