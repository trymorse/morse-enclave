package promptcheck

import "context"

const PictureQuestion = "You are a safety filter for an app store. Look at the picture. Answer yes if it shows nudity (bare genitals, buttocks or female breasts, including in paintings, drawings and sculpture), sexual activity, sexual fluids or toys, see-through clothing that reveals those, or a person posed or undressing for a sexual purpose. Ordinary swimwear, sportswear, underwear in a shop photo, shirtless men, breastfeeding with nothing bared, and medical or everyday pictures are no. Reply with one word: yes or no."

const pictureCut = 0.2

type PictureScorer interface {
	ScorePicture(ctx context.Context, dataURL string) (float64, error)
}

func RefusesPicture(score float64) (bool, error) {
	if !(score >= 0 && score <= 1) {
		return false, ErrMalformed
	}
	return score >= pictureCut, nil
}
