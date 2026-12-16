package routes

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"morse/backend/internal/catalog"
)

// why: a model id names its maker, never its host (MORS-6479), so a host's spelling such as phala/ lives only as an
// e2ee endpoint's sealed name. Slugs follow OpenRouter's spelling; a new lab adds one reviewed line here.
var labSlugs = map[string][]string{
	"Abliteration": {"abliteration"},
	// why: Alibaba spells its chat models qwen and its picture and video models alibaba.
	"Alibaba":           {"qwen", "alibaba"},
	"Amazon":            {"amazon"},
	"Anthropic":         {"anthropic"},
	"Black Forest Labs": {"black-forest-labs"},
	"Bria":              {"bria"},
	"ByteDance":         {"bytedance"},
	"CircleStone Labs":  {"circlestone-labs"},
	"DeepSeek":          {"deepseek"},
	"Google":            {"google"},
	"HeyGen":            {"heygen"},
	"Ideogram":          {"ideogram"},
	"Kling AI":          {"klingai"},
	"Krea":              {"krea"},
	"Meta":              {"meta", "meta-llama"},
	"Microsoft":         {"microsoft"},
	"MiniMax":           {"minimax"},
	"Mistral AI":        {"mistralai"},
	"Moonshot AI":       {"moonshotai"},
	"NVIDIA":            {"nvidia"},
	"OpenAI":            {"openai"},
	"Parallel":          {"parallel"},
	"Pruna AI":          {"prunaai"},
	// why: civitai is the hub these fine-tunes are published on, not the host that serves them.
	"Stable Diffusion XL fine-tunes": {"civitai"},
	"StepFun":                        {"stepfun"},
	"Tencent":                        {"tencent"},
	"Thinking Machines":              {"thinkingmachines"},
	"Xiaomi":                         {"xiaomi"},
	"Z.ai":                           {"z-ai"},
	"hexgrad":                        {"hexgrad"},
	"inclusionAI":                    {"inclusionai"},
	// why: spicyapi.ai's Studio models keep the slug of the lab whose model each one tunes, such as alibaba/z-image-spicy.
	"spicyapi.ai": {"alibaba", "bytedance", "minimax", "lightricks", "vidu"},
	"xAI":         {"x-ai"},
	// why: the self-hosted builds name their builder as lab and keep the slug of the lab whose weights they tune.
	"nokeepai": {"thinkingmachines"},
	"Morse-AI": {"prism-ml", "qwen"},
}

type ModelIDException struct {
	ID  catalog.ModelID `json:"id"`
	Why string          `json:"why"`
}

func prefixOf(id catalog.ModelID) string {
	prefix, _, _ := strings.Cut(string(id), "/")
	return prefix
}

func checkModelIDs(models []model, aliases []Alias, exceptions []ModelIDException) error {
	excepted := map[catalog.ModelID]bool{}
	for _, x := range exceptions {
		switch {
		case strings.TrimSpace(x.Why) == "":
			return fmt.Errorf("model_id_exceptions holds %q with no why; say why the id cannot follow the rule yet", x.ID)
		case !slices.ContainsFunc(models, func(m model) bool { return m.id == x.ID }):
			return fmt.Errorf("model_id_exceptions holds %q, which the file does not list; remove that exception", x.ID)
		}
		excepted[x.ID] = true
	}
	for _, m := range models {
		if excepted[m.id] {
			continue
		}
		if err := labPrefix(m); err != nil {
			return err
		}
		if err := basePrefix(m); err != nil {
			return err
		}
	}
	for _, a := range aliases {
		if err := slashedAliasSealed(a, models); err != nil {
			return err
		}
	}
	return nil
}

func labPrefix(m model) error {
	var lab string
	if json.Unmarshal(m.fields["lab"], &lab) != nil || lab == "" {
		return nil
	}
	slugs, known := labSlugs[lab]
	if !known {
		return fmt.Errorf("model %q names lab %q, which the model id lab table does not list; add the lab and its slug to labSlugs in internal/routes/modelids.go", m.id, lab)
	}
	if prefix := prefixOf(m.id); !slices.Contains(slugs, prefix) {
		return fmt.Errorf("model %q starts with %s/, which is not a slug of its lab %s; a model id names its maker, not its host, so rename it to %s/%s", m.id, prefix, lab, slugs[0], strings.TrimPrefix(string(m.id), prefix+"/"))
	}
	return nil
}

func basePrefix(m model) error {
	var base catalog.ModelID
	if json.Unmarshal(m.fields["base_model"], &base) != nil || base == "" {
		return nil
	}
	if prefixOf(m.id) != prefixOf(base) {
		return fmt.Errorf("model %q is a build of %q and must keep its base's prefix; rename it to %s/%s", m.id, base, prefixOf(base), strings.TrimPrefix(string(m.id), prefixOf(m.id)+"/"))
	}
	return nil
}

func slashedAliasSealed(a Alias, models []model) error {
	if !strings.Contains(a.Name, "/") {
		return nil
	}
	i := slices.IndexFunc(models, func(m model) bool { return m.id == a.Model })
	if i >= 0 && slices.ContainsFunc(models[i].endpoints, func(e endpoint) bool { return e.id == a.Endpoint && e.sealed() }) {
		return nil
	}
	return fmt.Errorf("alias %q has a slash but names endpoint %q of model %q, which is not e2ee; a name with a slash is a model id or the name an e2ee endpoint is sealed under, so drop the prefix from the alias", a.Name, a.Endpoint, a.Model)
}
