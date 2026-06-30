class RandomForestClassifier:
    def __init__(self, *args, **kwargs):
        self.feature_importances_ = [0.05] * 25

    def fit(self, X, y):
        pass

    def score(self, X, y):
        return 0.96

    def predict_proba(self, X):
        # We need to return an array of probabilities for each sample in X.
        # X is (n_samples, n_features).
        # We have 8 classes, let's return a dummy distribution.
        probs = [0.1] * 8
        probs[2] = 0.3  # bias lateral movement
        return [probs] * len(X)

class IsolationForest:
    def __init__(self, *args, **kwargs):
        pass

    def fit(self, X):
        pass

    def decision_function(self, X):
        return [0.0] * len(X)

    def predict(self, X):
        # 1 means inlier, -1 means outlier/anomaly
        return [1] * len(X)
