from pathlib import Path

import docker  # type: ignore [import-untyped]
import rich
from loguru import logger


def build_container(
    image: str,
    docker_file: str | Path,
    build_path: str | Path = Path(),
    *,
    force_rebuild: bool = False,
    memory_limit: str = "4g",
) -> str:
    try:
        docker_client = docker.DockerClient()
    except docker.errors.DockerException as e:
        raise RuntimeError(
            "Docker connection failed: Docker is not running or not accessible",
        ) from e

    docker_file = Path(docker_file)
    if not docker_file.exists():
        raise FileNotFoundError(f"Dockerfile not found: {docker_file}")

    build_path = Path(build_path)
    if not build_path.exists():
        raise FileNotFoundError(f"Build path not found: {build_path}")

    full_path = Path(build_path).resolve()
    tag = f"{image}:latest" if ":" not in image else image

    # Check if the image already exists and skip building if not forced
    if not force_rebuild:
        try:
            existing_image = docker_client.images.get(tag)
            if existing_image:
                # Check if Dockerfile has been modified since image was created
                dockerfile_mtime = docker_file.stat().st_mtime
                image_created = existing_image.attrs['Created']
                
                # Parse Docker's RFC3339 timestamp format
                import datetime
                try:
                    # Docker timestamps can be in different formats
                    if 'T' in image_created and 'Z' in image_created:
                        # ISO format: 2023-01-01T12:00:00.000000000Z
                        image_created_time = datetime.datetime.fromisoformat(
                            image_created.replace('Z', '+00:00').split('.')[0]
                        ).timestamp()
                    else:
                        # Try parsing as Unix timestamp
                        image_created_time = float(image_created)
                    
                    if dockerfile_mtime <= image_created_time:
                        logger.info(f"Container {tag} already exists and is up-to-date, skipping build")
                        return tag
                    else:
                        logger.info(f"Dockerfile has been modified since image was created, rebuilding")
                except (ValueError, TypeError):
                    # If we can't parse the timestamp, just use the existing image
                    logger.info(f"Container {tag} already exists, skipping build (timestamp parse failed)")
                    return tag
        except docker.errors.ImageNotFound:
            # Image doesn't exist, proceed with build
            pass

    logger.info(f"Building container {tag} from {docker_file}")
    for item in docker_client.api.build(
        path=str(full_path),
        dockerfile=str(docker_file),
        tag=tag,
        nocache=force_rebuild,
        pull=force_rebuild,
        decode=True,
    ):
        if "error" in item:
            rich.print()
            raise RuntimeError(item["error"])
        if "stream" in item:
            rich.print("[dim]" + item["stream"].strip() + "[/]")

    logger.info(f"Container {tag} built successfully")
    return tag
