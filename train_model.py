# Legacy entry point. It used to train on ["Length"] only, which produced a model that
# anomaly_detector.py (expects [packet_length, time_delta]) could not use. It now
# delegates to model_trainer.py so there is one feature contract.
from model_trainer import train_model

if __name__ == "__main__":
    train_model()
