from botocore.exceptions import ClientError
from .base import DiscoveredResource, normalize_region
from .registry import DISCOVERABLE_SERVICES


def discover_regions(session, fallback_region: str) -> list[str]:
    import logging
    logger = logging.getLogger(__name__)
    
    # Normalize fallback
    fallback = normalize_region(fallback_region, "us-east-1")
    logger.info("DISCOVER_REGIONS start session=%s fallback=%s", type(session), fallback)
    
    ec2 = session.client("ec2", region_name=fallback)
    regions_result = ec2.describe_regions(
        Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}],
        AllRegions=False,
    ).get("Regions", [])
    
    discovered = sorted({item["RegionName"] for item in regions_result if item.get("RegionName")})
    logger.info("DISCOVER_REGIONS raw result: %s", regions_result)
    logger.info("DISCOVER_REGIONS discovered: %s", discovered)
    
    return discovered or [fallback]


def discover_resources(session, regions: list[str]) -> list[DiscoveredResource]:
    resources: list[DiscoveredResource] = []
    for region in regions:
        ec2 = session.client("ec2", region_name=region)
        groups = ec2.describe_security_groups().get("SecurityGroups", [])
        resources.extend(DiscoveredResource("EC2", region, group["GroupId"], "AWS::EC2::SecurityGroup") for group in groups)
        resources.extend(DiscoveredResource("VPC", region, vpc["VpcId"], "AWS::EC2::VPC") for vpc in ec2.describe_vpcs().get("Vpcs", []))
    try:
        s3 = session.client("s3", region_name=regions[0])
        resources.extend(DiscoveredResource("S3", "global", bucket["Name"], "AWS::S3::Bucket", f"arn:aws:s3:::{bucket['Name']}") for bucket in s3.list_buckets().get("Buckets", []))
    except ClientError:
        pass
    return resources
