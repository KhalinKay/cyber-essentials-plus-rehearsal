@{
    Severity     = 'Error', 'Warning'
    ExcludeRules = @(
        'PSAvoidUsingWriteHost' # The commands print coloured results for people to read.
        'PSReviewUnusedParameter' # Every device check takes the same three values, and some need only one.
        'PSUseShouldProcessForStateChangingFunctions' # New-Result only builds an object in memory.
    )
}
