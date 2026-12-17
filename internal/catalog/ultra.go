package catalog

const (
	Ultra1017Model           = "deepseek/deepseek-v4.1-flash-1017"
	Ultra1017UncensoredModel = "deepseek/deepseek-v4.1-flash-1017-abliterated"
	Ultra1214Model           = "deepseek/deepseek-v4.1-flash-1214"
	Ultra1214UncensoredModel = "deepseek/deepseek-v4.1-flash-1214-uncensored"
)

func Ultra1214Target(model string) (string, bool) {
	switch model {
	case Ultra1017Model:
		return Ultra1214Model, true
	case Ultra1017UncensoredModel:
		return Ultra1214UncensoredModel, true
	default:
		return "", false
	}
}
