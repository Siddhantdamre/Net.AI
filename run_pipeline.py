import os
import subprocess
import sys

# The steps live in the repository root (there is no scripts/ directory).
ROOT = os.path.dirname(os.path.abspath(__file__))


def step(name):
    subprocess.run([sys.executable, os.path.join(ROOT, name)], check=True, cwd=ROOT)


def run_pipeline():
    try:
        print("Step 1: Capturing packets...")
        step("traffic_capturer.py")

        print("\nStep 2: Preprocessing data...")
        step("data_preprocessor.py")

        print("\nStep 3: Training the model...")
        step("model_trainer.py")

        print("\nStep 4: Detecting anomalies...")
        step("anomaly_detector.py")

        print("\nPipeline completed successfully!")
    except subprocess.CalledProcessError as e:
        print(f"Error during execution: {e}")
    except Exception as e:
        print(f"Unexpected error: {e}")

if __name__ == "__main__":
    run_pipeline()
