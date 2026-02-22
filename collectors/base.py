"""
WirelessGuard AI - Base Collector
Abstract base class for all data collectors/sensors.
"""

import abc
import json
import logging
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional


class BaseCollector(abc.ABC):
    """Abstract base collector that all tool collectors inherit from."""

    def __init__(self, name: str, config: Dict[str, Any], data_dir: str):
        self.name = name
        self.config = config
        self.data_dir = data_dir
        self.logger = logging.getLogger(f"wirelessguard.collector.{name}")
        self.enabled = config.get("enabled", True)
        self._last_collection = None
        self._collection_count = 0
        self._errors: List[Dict[str, Any]] = []

        os.makedirs(data_dir, exist_ok=True)

    @abc.abstractmethod
    def check_availability(self) -> bool:
        """Check if the underlying tool is available and accessible."""
        pass

    @abc.abstractmethod
    def collect(self) -> Dict[str, Any]:
        """
        Collect data from the tool.
        Returns a structured dictionary of collected data.
        """
        pass

    @abc.abstractmethod
    def get_status(self) -> Dict[str, Any]:
        """Get the current status of the collector."""
        pass

    def save_data(self, data: Dict[str, Any], filename: Optional[str] = None) -> str:
        """Save collected data to a JSON file."""
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"{self.name}_{timestamp}.json"

        filepath = os.path.join(self.data_dir, filename)

        enriched_data = {
            "collector": self.name,
            "timestamp": datetime.now().isoformat(),
            "collection_id": self._collection_count,
            "data": data,
        }

        with open(filepath, "w") as f:
            json.dump(enriched_data, f, indent=2, default=str)

        self.logger.debug(f"Data saved to {filepath}")
        return filepath

    def safe_collect(self) -> Optional[Dict[str, Any]]:
        """Wrapper around collect() with error handling."""
        if not self.enabled:
            self.logger.info(f"{self.name} collector is disabled.")
            return None

        try:
            self.logger.info(f"Starting collection from {self.name}...")
            start_time = time.time()
            data = self.collect()
            elapsed = time.time() - start_time

            self._last_collection = datetime.now()
            self._collection_count += 1

            self.logger.info(
                f"{self.name} collection #{self._collection_count} "
                f"completed in {elapsed:.2f}s"
            )

            # Save raw data
            self.save_data(data)

            return data

        except Exception as e:
            error_info = {
                "timestamp": datetime.now().isoformat(),
                "error": str(e),
                "type": type(e).__name__,
            }
            self._errors.append(error_info)
            self.logger.error(f"{self.name} collection failed: {e}")
            return None

    def get_base_status(self) -> Dict[str, Any]:
        """Get base status information common to all collectors."""
        return {
            "name": self.name,
            "enabled": self.enabled,
            "available": self.check_availability(),
            "last_collection": (
                self._last_collection.isoformat() if self._last_collection else None
            ),
            "total_collections": self._collection_count,
            "recent_errors": self._errors[-5:],
        }
