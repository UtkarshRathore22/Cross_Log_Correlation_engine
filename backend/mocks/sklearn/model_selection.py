def train_test_split(X, y, *args, **kwargs):
    # Just return the same inputs for train and test
    return X, X, y, y
